import copy
import json
import platform
import re
import socket
import statistics
import subprocess
import threading
import time
from hashlib import sha256
from urllib.parse import urlparse

import dns.dnssec
import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.resolver
import dns.rdatatype
import dns.reversename
import dns.zone
import httpx
import pingparsing

from dnsrisk.services import build_records_from_section, find_trust_host, infer_zone_domain
from netprobe.constants import (
    PROTOCOL_DNS,
    PROTOCOL_HTTP,
    PROTOCOL_MTR,
    PROTOCOL_PING,
    PROTOCOL_TRACEROUTE,
)


TTL_RE = re.compile(r"ttl[=\s:]+(\d+)", re.IGNORECASE)
PING_STATS_RE = re.compile(
    r"(?:Packets:\s*Sent\s*=\s*(?P<sent_en>\d+),\s*Received\s*=\s*(?P<recv_en>\d+),\s*Lost\s*=\s*(?P<lost_en>\d+)\s*\((?P<loss_en>\d+)%\s*loss\))|"
    r"(?:数据包:\s*已发送\s*=\s*(?P<sent_zh>\d+)[，,]\s*已接收\s*=\s*(?P<recv_zh>\d+)[，,]\s*丢失\s*=\s*(?P<lost_zh>\d+)\s*\((?P<loss_zh>\d+)%\s*丢失\))",
    re.IGNORECASE,
)
PING_RTT_RE = re.compile(
    r"(?:Minimum\s*=\s*(?P<min_en>\d+)ms,\s*Maximum\s*=\s*(?P<max_en>\d+)ms,\s*Average\s*=\s*(?P<avg_en>\d+)ms)|"
    r"(?:最短\s*=\s*(?P<min_zh>\d+)ms[，,]\s*最长\s*=\s*(?P<max_zh>\d+)ms[，,]\s*平均\s*=\s*(?P<avg_zh>\d+)ms)",
    re.IGNORECASE,
)
MS_TOKEN_RE = re.compile(r"(?P<value><?\d+(?:\.\d+)?)\s*ms", re.IGNORECASE)
IPV4_RE = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")
PATHPING_LOSS_RE = re.compile(r"(\d+)\s*/\s*(\d+)\s*=\s*(\d+)%")
MTR_TEXT_HOP_RE = re.compile(
    r"^\s*(?P<hop>\d+)\.\|\-\-\s+(?P<host>\S+)\s+(?P<loss>\d+(?:\.\d+)?)%\s+(?P<snt>\d+)\s+"
    r"(?P<last>\d+(?:\.\d+)?)\s+(?P<avg>\d+(?:\.\d+)?)\s+(?P<best>\d+(?:\.\d+)?)\s+"
    r"(?P<wrst>\d+(?:\.\d+)?)\s+(?P<stdev>\d+(?:\.\d+)?)$"
)

DNS_RECORD_TYPES = {"A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "AXFR"}
DNS_SERVER_MODES = {"resolver", "authoritative"}
PUBLIC_ROOT_HINTS = [
    "198.41.0.4",
    "199.9.14.201",
    "192.33.4.12",
    "199.7.91.13",
    "192.203.230.10",
    "192.5.5.241",
    "192.112.36.4",
    "198.97.190.53",
    "192.36.148.17",
    "192.58.128.30",
    "193.0.14.129",
    "199.7.83.42",
    "202.12.27.33",
]
LAB_TRACE_ROOTS = {
    "test": ["10.250.30.54", "10.250.30.56"],
    "tlddel": ["10.250.30.54", "10.250.30.56"],
    "tldtamper": ["10.250.30.54", "10.250.30.56"],
}

# 终端权威 IP 的方法证据（延迟分布 / MTR 路由）缓存：
# 同一扫描批次里大量域名共用同一组权威 NS/IP，按终端 IP 复用结果避免重复执行 MTR。
METHOD_EVIDENCE_CACHE_TTL_SECONDS = 300
_METHOD_EVIDENCE_CACHE = {}
_METHOD_EVIDENCE_INFLIGHT = {}
_METHOD_EVIDENCE_CACHE_LOCK = threading.Lock()


def clear_method_evidence_cache():
    with _METHOD_EVIDENCE_CACHE_LOCK:
        _METHOD_EVIDENCE_CACHE.clear()
        _METHOD_EVIDENCE_INFLIGHT.clear()


def _get_or_compute_method_evidence(cache_key, factory, ttl=METHOD_EVIDENCE_CACHE_TTL_SECONDS):
    """线程安全 + 同 key 单飞：并发请求同一终端 IP 时只计算一次，其余线程等待复用结果。"""
    now = time.monotonic()
    with _METHOD_EVIDENCE_CACHE_LOCK:
        entry = _METHOD_EVIDENCE_CACHE.get(cache_key)
        if entry and entry[0] > now:
            return copy.deepcopy(entry[1])
        event = _METHOD_EVIDENCE_INFLIGHT.get(cache_key)
        if event is None:
            event = threading.Event()
            _METHOD_EVIDENCE_INFLIGHT[cache_key] = event
            owner = True
        else:
            owner = False
    if not owner:
        event.wait(timeout=120)
        with _METHOD_EVIDENCE_CACHE_LOCK:
            entry = _METHOD_EVIDENCE_CACHE.get(cache_key)
            if entry and entry[0] > time.monotonic():
                return copy.deepcopy(entry[1])
        return factory()
    try:
        result = factory()
        with _METHOD_EVIDENCE_CACHE_LOCK:
            if len(_METHOD_EVIDENCE_CACHE) > 4096:
                current = time.monotonic()
                for key in [k for k, value in _METHOD_EVIDENCE_CACHE.items() if value[0] <= current]:
                    _METHOD_EVIDENCE_CACHE.pop(key, None)
            _METHOD_EVIDENCE_CACHE[cache_key] = (time.monotonic() + float(ttl or METHOD_EVIDENCE_CACHE_TTL_SECONDS), copy.deepcopy(result))
        return result
    finally:
        with _METHOD_EVIDENCE_CACHE_LOCK:
            _METHOD_EVIDENCE_INFLIGHT.pop(cache_key, None)
        event.set()


def normalize_trace_root_servers(values):
    if values is None:
        return []
    if isinstance(values, str):
        candidates = re.split(r"[\s,;]+", values)
    else:
        candidates = values
    normalized = []
    seen = set()
    for item in candidates or []:
        current = str(item or "").strip()
        if not current or current in seen:
            continue
        seen.add(current)
        normalized.append(current)
    return normalized[:8]


def normalize_headers(headers):
    return {key: value for key, value in headers.items()}


def execute_probe(protocol, target, options, region=None, node=None):
    if protocol == PROTOCOL_HTTP:
        return execute_http_probe(target, options, region=region, node=node)
    if protocol == PROTOCOL_PING:
        return execute_ping_probe(target, options, region=region, node=node)
    if protocol == PROTOCOL_DNS:
        return execute_dns_probe(target, options, region=region, node=node)
    if protocol == PROTOCOL_MTR:
        return execute_mtr_probe(target, options, region=region, node=node)
    if protocol == PROTOCOL_TRACEROUTE:
        return execute_traceroute_probe(target, options, region=region, node=node)
    raise ValueError("unsupported protocol: %s" % protocol)


def normalize_dns_query_step(step, target):
    step = dict(step or {})
    record_type = str(step.get("record_type", step.get("query_type", "A"))).upper()
    if record_type not in DNS_RECORD_TYPES:
        raise ValueError("unsupported dns record type: %s" % record_type)
    transport = str(step.get("transport", "udp")).lower()
    if transport not in {"udp", "tcp"}:
        raise ValueError("unsupported dns transport: %s" % transport)
    if record_type == "AXFR":
        transport = "tcp"
    server_mode = str(step.get("server_mode", "resolver")).lower()
    if server_mode not in DNS_SERVER_MODES:
        raise ValueError("unsupported dns server mode: %s" % server_mode)
    repeat_count = max(1, min(5, int(step.get("repeat_count", 1) or 1)))
    query_name = str(step.get("query_name") or target).strip().rstrip(".")
    return {
        "query_name": query_name,
        "record_type": record_type,
        "transport": transport,
        "server_mode": server_mode,
        "repeat_count": repeat_count,
        "edns": bool(step.get("edns", True)),
        "dnssec": bool(step.get("dnssec", False)),
        "random_label": bool(step.get("random_label", False)),
    }


def build_compare_query_plan(target, options):
    resolver_step = normalize_dns_query_step(
        {
            "query_name": target,
            "record_type": options.get("record_type", "A"),
            "transport": options.get("transport", "udp"),
            "server_mode": options.get("server_mode", "resolver"),
            "repeat_count": options.get("repeat_count", 1),
            "edns": options.get("edns", True),
            "dnssec": options.get("dnssec", False),
        },
        target,
    )
    plan = [resolver_step]
    trust_context = options.get("trust_context") if isinstance(options.get("trust_context"), dict) else None
    if options.get("compare_with_trust"):
        if trust_context is not None:
            # 控制器已把基线快照下发到 options，这里不再访问数据库（远程探针无主控 DB 凭据）
            has_trust = bool(trust_context.get("has_trust"))
            allow_rebind = bool(trust_context.get("allow_rebind"))
            zone_domain = trust_context.get("zone_domain") or infer_zone_domain(target)
        else:
            trust_host = find_trust_host(target)
            has_trust = bool(trust_host)
            allow_rebind = bool(trust_host.allow_rebind) if trust_host else False
            zone_domain = trust_host.domain.domain if trust_host and trust_host.domain_id else infer_zone_domain(target)
    else:
        has_trust = False
        allow_rebind = False
        zone_domain = infer_zone_domain(target)
    if has_trust:
        if not allow_rebind:
            plan[0]["repeat_count"] = max(plan[0]["repeat_count"], 2)
            plan.append(
                normalize_dns_query_step(
                    {
                        "query_name": target,
                        "record_type": options.get("record_type", "A"),
                        "transport": options.get("transport", "udp"),
                        "server_mode": "authoritative",
                        "repeat_count": max(int(options.get("repeat_count", 1) or 1), 2),
                        "edns": options.get("edns", True),
                        "dnssec": options.get("dnssec", False),
                    },
                    target,
                )
            )
        plan.append(normalize_dns_query_step({"query_name": zone_domain, "record_type": "NS"}, target))
        plan.append(normalize_dns_query_step({"query_name": zone_domain, "record_type": "SOA"}, target))
        plan.append(
            normalize_dns_query_step(
                {"query_name": zone_domain, "record_type": "AXFR", "transport": "tcp", "server_mode": "authoritative"},
                target,
            )
        )
        plan.append(
            normalize_dns_query_step(
                {"query_name": zone_domain, "record_type": "A", "random_label": True},
                target,
            )
        )
    return plan, zone_domain


def clean_dns_probe_options(target, options):
    options = dict(options or {})
    record_type = str(options.get("record_type", "A")).upper()
    if record_type not in DNS_RECORD_TYPES:
        raise ValueError("unsupported dns record type: %s" % record_type)
    transport = str(options.get("transport", "udp")).lower()
    if transport not in {"udp", "tcp"}:
        raise ValueError("unsupported dns transport: %s" % transport)
    server_mode = str(options.get("server_mode", "resolver")).lower()
    if server_mode not in DNS_SERVER_MODES:
        raise ValueError("unsupported dns server mode: %s" % server_mode)
    cleaned = {
        "resolver": str(options.get("resolver", "8.8.8.8")).strip() or "8.8.8.8",
        "record_type": record_type,
        "timeout": max(1, min(20, float(options.get("timeout", 3) or 3))),
        "transport": transport,
        "server_mode": server_mode,
        "repeat_count": max(1, min(5, int(options.get("repeat_count", 1) or 1))),
        "edns": bool(options.get("edns", True)),
        "dnssec": bool(options.get("dnssec", False)),
        "random_label": bool(options.get("random_label", False)),
        "compare_with_trust": bool(options.get("compare_with_trust", False)),
        "trace_resolution_path": bool(options.get("trace_resolution_path", options.get("compare_with_trust", False))),
        "trace_root_servers": normalize_trace_root_servers(options.get("trace_root_servers")),
        "trace_max_hops": max(1, min(8, int(options.get("trace_max_hops", 8) or 8))),
        "trace_max_ns_per_hop": max(1, min(3, int(options.get("trace_max_ns_per_hop", 3) or 3))),
        "trace_transport": str(options.get("trace_transport") or "udp").strip().lower() if str(options.get("trace_transport") or "udp").strip().lower() in {"udp", "tcp"} else "udp",
        "capture_delegation_baseline": bool(options.get("capture_delegation_baseline", False)),
        "collect_dnssec_validation": bool(options.get("collect_dnssec_validation", False)),
        "collect_tld_root_probe": bool(options.get("collect_tld_root_probe", options.get("compare_with_trust", False))),
        "tld_root_servers": normalize_trace_root_servers(options.get("tld_root_servers") or options.get("trace_root_servers")),
        "collect_registration_info": bool(options.get("collect_registration_info", options.get("compare_with_trust", False))),
        "collect_reverse_dns_validation": bool(options.get("collect_reverse_dns_validation", options.get("compare_with_trust", False))),
        "collect_ttl_path_hijack": bool(options.get("collect_ttl_path_hijack", options.get("compare_with_trust", False))),
        "ttl_path_target_ip": str(options.get("ttl_path_target_ip") or "").strip(),
        "collect_root_mirror_info": bool(options.get("collect_root_mirror_info", options.get("compare_with_trust", False))),
        "dnssec_resolvers": [
            str(item).strip()
            for item in (options.get("dnssec_resolvers") or [])
            if str(item or "").strip()
        ][:4],
        "confirmation_resolvers": [
            str(item).strip()
            for item in (options.get("confirmation_resolvers") or [])
            if str(item or "").strip()
        ][:4],
        "latency_transport": str(options.get("latency_transport") or options.get("trace_transport") or "udp").strip().lower() if str(options.get("latency_transport") or options.get("trace_transport") or "udp").strip().lower() in {"udp", "tcp"} else "udp",
        "authority_method_analysis": bool(options.get("authority_method_analysis", options.get("compare_with_trust", False))),
        "route_path_analysis": bool(options.get("route_path_analysis", True)),
        "latency_sample_count": max(1, min(5, int(options.get("latency_sample_count", 5) or 5))),
        "route_max_hops": max(3, min(30, int(options.get("route_max_hops", 16) or 16))),
        "trust_context": options.get("trust_context") if isinstance(options.get("trust_context"), dict) else None,
    }
    query_plan = options.get("query_plan") or []
    if query_plan:
        cleaned["query_plan"] = [normalize_dns_query_step(step, target) for step in query_plan]
        cleaned["zone_domain"] = infer_zone_domain(target)
    else:
        cleaned["query_plan"], cleaned["zone_domain"] = build_compare_query_plan(target, cleaned)
    return cleaned


def _trace_labels(query_name):
    return [item for item in normalize_dns_name(query_name).split(".") if item]


def _trace_root_servers(query_name, explicit_roots=None):
    explicit = normalize_trace_root_servers(explicit_roots)
    if explicit:
        return explicit
    labels = _trace_labels(query_name)
    tld = labels[-1] if labels else ""
    return LAB_TRACE_ROOTS.get(tld) or PUBLIC_ROOT_HINTS


def _extract_rr_values(lines, rrtype=None, rrname=None):
    values = []
    for line in lines or []:
        parts = str(line or "").strip().split()
        if len(parts) < 5:
            continue
        name = normalize_dns_name(parts[0])
        current_type = parts[-2].upper()
        value = parts[-1].rstrip(".")
        if rrtype and current_type != rrtype.upper():
            continue
        if rrname and name != normalize_dns_name(rrname):
            continue
        values.append(value)
    return values


def _extract_ns_from_authority(authority_lines):
    return _extract_rr_values(authority_lines, rrtype="NS")


def _extract_ns_owner(lines):
    for line in lines or []:
        parts = str(line or "").strip().split()
        if len(parts) < 5:
            continue
        if parts[-2].upper() == "NS":
            return normalize_dns_name(parts[0])
    return ""


def _build_delegation_chain(trace, zone_domain=""):
    """从解析路径 trace 提取本次解析经过的各级委派 NS/Glue（用于中间委派层基线）。"""
    zone_suffix = normalize_dns_name(zone_domain)
    chain = {}
    for hop in (trace or {}).get("hops") or []:
        if hop.get("errorKind") or str(hop.get("rcode") or "").upper() != "NOERROR":
            continue
        owner = normalize_dns_name(hop.get("nsOwner") or "")
        if not owner:
            continue
        if zone_suffix and not (owner == zone_suffix or owner.endswith("." + zone_suffix)):
            continue
        ns_values = {
            normalize_dns_name(item)
            for item in (hop.get("ns") or hop.get("answerNs") or [])
            if normalize_dns_name(item)
        }
        if not ns_values:
            continue
        entry = chain.setdefault(owner, {"zone": owner, "nsNames": set(), "glueMap": {}})
        entry["nsNames"].update(ns_values)
        glue_map = hop.get("glueMap") if isinstance(hop.get("glueMap"), dict) else {}
        for ns_name, ips in glue_map.items():
            normalized_ns = normalize_dns_name(ns_name)
            if not normalized_ns:
                continue
            values = entry["glueMap"].setdefault(normalized_ns, set())
            for ip in ips or []:
                current = str(ip or "").strip()
                if current:
                    values.add(current)
    result = []
    for zone in sorted(chain.keys()):
        entry = chain[zone]
        glue_map = {
            name: sorted(ips)
            for name, ips in sorted(entry["glueMap"].items())
            if ips
        }
        glue_ips = sorted({ip for ips in glue_map.values() for ip in ips})
        result.append(
            {
                "zone": zone,
                "nsNames": sorted(entry["nsNames"]),
                "glueIps": glue_ips,
                "glueMap": glue_map,
            }
        )
    return result


def _delegation_candidate_zones(qname, zone_domain):
    q = normalize_dns_name(qname)
    z = normalize_dns_name(zone_domain)
    if not q or not z or not (q == z or q.endswith("." + z)):
        return []
    q_labels = [item for item in q.split(".") if item]
    z_labels = [item for item in z.split(".") if item]
    if len(q_labels) <= len(z_labels):
        return []
    zone_start = len(q_labels) - len(z_labels)
    candidates = []
    for start in range(0, zone_start):
        name = ".".join(q_labels[start:])
        if name and name not in candidates:
            candidates.append(name)
    return candidates[:5]


def _extract_glue_map(additional_lines):
    glue = {}
    for line in additional_lines or []:
        parts = str(line or "").strip().split()
        if len(parts) < 5:
            continue
        rrtype = parts[-2].upper()
        value = parts[-1]
        if rrtype not in {"A", "AAAA"} or not is_ip(value):
            continue
        glue.setdefault(normalize_dns_name(parts[0]), []).append(value)
    return glue



def _dnspython_resolve(resolver, name, rrtype):
    """兼容 dnspython 1.x（probe-agent 镜像使用 1.16）与 2.x。"""
    if hasattr(resolver, "resolve"):
        return resolver.resolve(name, rrtype)
    return resolver.query(name, rrtype)


def _resolve_ns_ips(ns_names, resolver_ip, timeout, max_ns_per_hop):
    if not resolver_ip or not ns_names:
        return []
    host, port = split_dns_server(resolver_ip)
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = [host]
    resolver.port = port
    resolver.timeout = timeout
    resolver.lifetime = timeout
    resolved = []
    for ns_name in ns_names[:max_ns_per_hop]:
        for rrtype in ("A", "AAAA"):
            try:
                answer = _dnspython_resolve(resolver, ns_name, rrtype)
            except Exception:
                continue
            for item in answer:
                value = item.to_text()
                if is_ip(value) and value not in resolved:
                    resolved.append(value)
                    if len(resolved) >= max_ns_per_hop:
                        return resolved
    return resolved


def summarize_resolution_trace(trace):
    if not trace:
        return ""
    hops = []
    for hop in trace.get("hops") or []:
        ns_values = hop.get("ns") or []
        answer_values = hop.get("answer") or []
        label = "%s@%s:%s" % (hop.get("role") or "hop", hop.get("server") or "", hop.get("rcode") or "")
        if ns_values:
            label += " ns=%s" % ",".join(ns_values[:3])
        if answer_values:
            label += " answer=%s" % ",".join(answer_values[:3])
        hops.append(label)
    return "status=%s; terminalNs=%s; terminalIps=%s; %s" % (
        trace.get("status") or "",
        ",".join(trace.get("terminalNs") or []),
        ",".join(trace.get("terminalIps") or []),
        " | ".join(hops[:8]),
    )


def _first_authority_target(trace):
    if not isinstance(trace, dict):
        return {}
    ips = [str(item or "").strip() for item in trace.get("terminalIps") or [] if str(item or "").strip()]
    names = [str(item or "").strip().rstrip(".") for item in trace.get("terminalNs") or [] if str(item or "").strip()]
    if not ips:
        return {}
    return {"targetKind": "authority", "targetName": names[0] if names else "", "targetIp": ips[0]}


def _percentile(values, pct):
    samples = sorted([float(item) for item in values if item is not None])
    if not samples:
        return None
    if len(samples) == 1:
        return round(samples[0], 2)
    rank = (len(samples) - 1) * pct
    lower = int(rank)
    upper = min(lower + 1, len(samples) - 1)
    weight = rank - lower
    return round(samples[lower] * (1 - weight) + samples[upper] * weight, 2)


def _latency_metrics(samples, timeout_count):
    values = [float(item["latencyMs"]) for item in samples if item.get("latencyMs") is not None]
    if not values:
        return {
            "sampleCount": len(samples),
            "successCount": 0,
            "timeoutCount": int(timeout_count or 0),
            "minMs": None,
            "avgMs": None,
            "p95Ms": None,
            "maxMs": None,
            "stddevMs": None,
            "jitterMs": None,
        }
    avg = sum(values) / len(values)
    variance = sum((item - avg) ** 2 for item in values) / len(values)
    return {
        "sampleCount": len(samples),
        "successCount": len(values),
        "timeoutCount": int(timeout_count or 0),
        "minMs": round(min(values), 2),
        "avgMs": round(avg, 2),
        "p95Ms": _percentile(values, 0.95),
        "maxMs": round(max(values), 2),
        "stddevMs": round(variance ** 0.5, 2),
        "jitterMs": round(max(values) - min(values), 2),
    }


def collect_authority_latency_distribution(query_name, record_type, target, timeout, sample_count, transport="udp"):
    if not target.get("targetIp"):
        return {
            "methodCode": "latency_distribution_analysis",
            "targetKind": "authority",
            "status": "insufficient",
            "summary": "未获得终端权威 IP，跳过延迟分布分析",
            "metrics": {},
            "evidence": {"baselineStatus": "insufficient", "anomalyReasons": ["missing_authority_target"]},
            "rawOutput": "",
        }
    samples = []
    raw_parts = []
    timeout_count = 0
    for index in range(1, sample_count + 1):
        result = run_single_dns_query(
            query_name=query_name,
            record_type=record_type if record_type not in {"AXFR"} else "A",
            resolver_ip=target["targetIp"],
            timeout=timeout,
            transport=transport if str(transport or "").lower() in {"udp", "tcp"} else "udp",
            server_mode="resolver",
            edns=True,
            dnssec=False,
            recursion_desired=False,
        )
        raw_parts.append(result.get("raw_output") or result.get("error_message") or "")
        if result.get("error_kind") == "timeout" or result.get("rcode") == "TIMEOUT":
            timeout_count += 1
        samples.append(
            {
                "index": index,
                "rcode": result.get("rcode") or "",
                "latencyMs": result.get("latency_ms"),
                "errorKind": result.get("error_kind") or "",
            }
        )
    metrics = _latency_metrics(samples, timeout_count)
    status = "success" if metrics["successCount"] else "failed"
    summary = "权威 IP %s 延迟 avg=%s p95=%s timeout=%s/%s" % (
        target["targetIp"],
        metrics["avgMs"] if metrics["avgMs"] is not None else "--",
        metrics["p95Ms"] if metrics["p95Ms"] is not None else "--",
        metrics["timeoutCount"],
        metrics["sampleCount"],
    )
    return {
        "methodCode": "latency_distribution_analysis",
        "targetKind": target.get("targetKind") or "authority",
        "targetName": target.get("targetName") or "",
        "targetIp": target.get("targetIp") or "",
        "status": status,
        "summary": summary,
        "metrics": metrics,
        "evidence": {"samples": samples, "baselineStatus": "pending"},
        "rawOutput": "\n\n".join([item for item in raw_parts if item]).strip(),
    }


def collect_authority_route_path(target, timeout, max_hops):
    if not target.get("targetIp"):
        return {
            "methodCode": "route_path_analysis",
            "targetKind": "authority",
            "status": "insufficient",
            "summary": "未获得终端权威 IP，跳过路由路径分析",
            "metrics": {},
            "evidence": {"baselineStatus": "insufficient", "anomalyReasons": ["missing_authority_target"], "hops": []},
            "rawOutput": "",
        }
    route_options = {
        "max_hops": max_hops,
        "query_count": 1,
        "timeout": max(1, min(5, timeout)),
        "numeric": True,
        "complete_on_unreached": True,
    }
    result = execute_mtr_probe(target["targetIp"], route_options)
    engine = "mtr"
    if result.get("error_code") == "mtr_missing":
        result = execute_traceroute_probe(target["targetIp"], route_options)
        engine = "traceroute"
    detail = result.get("detail") or {}
    try:
        hops = json.loads(detail.get("hops_text") or "[]")
    except (TypeError, ValueError):
        hops = []
    metrics = {
        "engine": engine,
        "destinationReached": bool(detail.get("destination_reached")),
        "hopCount": int(detail.get("hop_count") or 0),
        "packetLossPct": detail.get("packet_loss_pct"),
        "avgLatencyMs": detail.get("avg_latency_ms") or result.get("latency_ms"),
        "lastAddress": (hops[-1].get("address") if hops else "") or result.get("resolved_target") or "",
    }
    status = "success" if result.get("success") else "failed"
    summary = "权威 IP %s 路由 %s hops=%s reached=%s" % (
        target["targetIp"],
        engine,
        metrics["hopCount"],
        "yes" if metrics["destinationReached"] else "no",
    )
    return {
        "methodCode": "route_path_analysis",
        "targetKind": target.get("targetKind") or "authority",
        "targetName": target.get("targetName") or "",
        "targetIp": target.get("targetIp") or "",
        "status": status,
        "summary": summary,
        "metrics": metrics,
        "evidence": {"hops": hops, "baselineStatus": "pending", "errorCode": result.get("error_code") or "", "errorMessage": result.get("error_message") or ""},
        "rawOutput": detail.get("raw_output_text") or "",
    }


_IPV6_ROUTE_CACHE = {"checked_at": None, "available": False}


def ipv6_route_available(ttl_seconds=600):
    # 本机没有 IPv6 出口时，追踪里的 IPv6 服务器必然失败，还会占掉同一跳的尝试次数。
    # UDP connect 只做路由选择、不发包；结果按进程缓存
    now = time.monotonic()
    checked_at = _IPV6_ROUTE_CACHE.get("checked_at")
    if checked_at is not None and now - checked_at < ttl_seconds:
        return _IPV6_ROUTE_CACHE["available"]
    available = False
    try:
        probe_socket = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        try:
            available = probe_socket.connect_ex(("2001:4860::8888", 53)) == 0
        finally:
            probe_socket.close()
    except OSError:
        available = False
    _IPV6_ROUTE_CACHE["checked_at"] = now
    _IPV6_ROUTE_CACHE["available"] = available
    return available


def trace_resolution_path(query_name, record_type="A", timeout=3, root_servers=None, resolver_ip="", max_hops=8, max_ns_per_hop=3, transport="udp"):
    qname = normalize_dns_name(query_name)
    labels = _trace_labels(qname)
    roots = _trace_root_servers(qname, root_servers)
    trace = {
        "status": "not_started",
        "hops": [],
        "terminalNs": [],
        "terminalIps": [],
        "errors": [],
        "rawSummary": "",
    }
    if not qname or not roots:
        trace["status"] = "error"
        trace["errors"].append({"type": "invalid_target", "message": "missing query name or root servers"})
        trace["rawSummary"] = summarize_resolution_trace(trace)
        return trace

    current_servers = list(roots)
    seen_servers = set()
    terminal_ns = []
    terminal_ips = []
    status = "partial"
    for hop_index in range(1, max_hops + 1):
        role = "root" if hop_index == 1 else ("tld" if hop_index == 2 else "auth")
        hop_recorded = False
        hop_success = False
        next_ns = []
        next_servers = []
        # 同一跳里后面的服务器成功应答时，前面服务器的超时/错误已被兜底，不计入 trace["errors"]
        hop_errors = []
        candidates = current_servers
        if not ipv6_route_available():
            # 没有 IPv6 出口时跳过 IPv6 服务器；整跳都是 IPv6 时保持原样，让失败照常暴露
            ipv4_candidates = [item for item in candidates if ":" not in str(item)]
            if ipv4_candidates:
                candidates = ipv4_candidates
        for server in candidates[:max_ns_per_hop]:
            if not server or (hop_index, server) in seen_servers:
                continue
            seen_servers.add((hop_index, server))
            primary_transport = transport if str(transport or "").lower() in {"udp", "tcp"} else "udp"
            step = run_single_dns_query(
                query_name=qname,
                record_type=record_type,
                resolver_ip=server,
                timeout=timeout,
                transport=primary_transport,
                server_mode="resolver",
                edns=True,
                dnssec=False,
                recursion_desired=False,
            )
            used_transport = primary_transport
            transport_fallback = False
            fallback_error = ""
            if primary_transport == "tcp" and (
                str(step.get("error_kind") or "").strip()
                or str(step.get("rcode") or "").upper() in {"TIMEOUT", "DNSERROR", "SERVFAIL", "REFUSED"}
            ):
                fallback_error = str(step.get("error_kind") or step.get("rcode") or "")
                try:
                    udp_step = run_single_dns_query(
                        query_name=qname,
                        record_type=record_type,
                        resolver_ip=server,
                        timeout=timeout,
                        transport="udp",
                        server_mode="resolver",
                        edns=True,
                        dnssec=False,
                        recursion_desired=False,
                    )
                except Exception:
                    udp_step = step
                used_transport = "udp"
                transport_fallback = True
                if not (
                    str(udp_step.get("error_kind") or "").strip()
                    or str(udp_step.get("rcode") or "").upper() in {"TIMEOUT", "DNSERROR", "SERVFAIL", "REFUSED"}
                ):
                    step = udp_step
                else:
                    # TCP/UDP 都失败时保留 UDP 的失败结果，同时记录 TCP 失败原因
                    step = udp_step if udp_step else step
            ns_values = _extract_ns_from_authority(step.get("authority") or [])
            answer_ns = _extract_rr_values(step.get("answer") or [], rrtype="NS")
            glue_map = _extract_glue_map(step.get("additional") or [])
            answer_ips = _extract_rr_values(step.get("answer") or [], rrtype="A") + _extract_rr_values(step.get("answer") or [], rrtype="AAAA")
            ns_owner = (
                _extract_ns_owner(step.get("authority") or [])
                or _extract_ns_owner(step.get("answer") or [])
                or ""
            )
            hop = {
                "index": hop_index,
                "role": role,
                "server": server,
                "rcode": step.get("rcode") or "",
                "latencyMs": step.get("latency_ms"),
                "ns": ns_values,
                "answerNs": answer_ns,
                "nsOwner": ns_owner,
                "glueMap": glue_map,
                "glueIps": sorted({ip for values in glue_map.values() for ip in values}),
                "answer": step.get("answer") or [],
                "authority": step.get("authority") or [],
                "additional": step.get("additional") or [],
                "errorKind": step.get("error_kind") or "",
                "errorMessage": step.get("error_message") or "",
                "flags": step.get("flags") or {},
                "transport": used_transport,
                "transportFallback": transport_fallback,
                "fallbackError": fallback_error,
            }
            trace["hops"].append(hop)
            hop_recorded = True
            if hop["errorKind"] or hop["rcode"] in {"TIMEOUT", "DNSERROR", "SERVFAIL", "REFUSED"}:
                hop_errors.append(
                    {
                        "hop": hop_index,
                        "role": role,
                        "server": server,
                        "type": hop["errorKind"] or hop["rcode"],
                        "message": hop["errorMessage"] or hop["rcode"],
                    }
                )
                continue
            hop_success = True
            if answer_ips or hop["flags"].get("aa"):
                # 终端 NS 以应答权威自己给出的 NS 为准，权威没带 NS 时才退回上级委派
                terminal_ns = answer_ns or ns_values or terminal_ns
                terminal_ips = [server]
                status = "complete"
                break
            next_ns = ns_values
            for ns_name in ns_values:
                for ip in glue_map.get(normalize_dns_name(ns_name)) or []:
                    if ip not in next_servers:
                        next_servers.append(ip)
            if not next_servers:
                next_servers = _resolve_ns_ips(ns_values, resolver_ip, timeout, max_ns_per_hop)
            if next_servers:
                break
        if status == "complete":
            break
        if not hop_recorded:
            trace["errors"].append({"hop": hop_index, "role": role, "type": "no_server", "message": "no server available"})
            status = "failed"
            break
        if not hop_success:
            trace["errors"].extend(hop_errors)
            status = "failed"
            break
        if not next_servers:
            terminal_ns = terminal_ns or next_ns
            status = "partial"
            break
        current_servers = next_servers
        terminal_ns = next_ns

    trace["status"] = status
    trace["terminalNs"] = sorted({normalize_dns_name(item) for item in terminal_ns if item})
    trace["terminalIps"] = sorted({item for item in terminal_ips if item})
    trace["rawSummary"] = summarize_resolution_trace(trace)
    return trace


def collect_root_service_probe(query_name=".", timeout=3, root_servers=None, transport="udp", max_servers=5):
    """独立探测多个根服务器对根区 . NS 的响应，避免只依赖目标域名链路或递归缓存。"""
    roots = normalize_trace_root_servers(root_servers) or _trace_root_servers(query_name or ".")
    roots = roots[:max_servers]
    outcomes = []
    for server in roots:
        try:
            step = run_single_dns_query(
                query_name=".",
                record_type="NS",
                resolver_ip=server,
                timeout=timeout,
                transport=transport if str(transport or "").lower() in {"udp", "tcp"} else "udp",
                server_mode="resolver",
                edns=True,
                dnssec=False,
                recursion_desired=False,
            )
        except Exception as exc:
            step = {
                "rcode": "DNSERROR",
                "latency_ms": None,
                "answer": [],
                "error_kind": "dns_error",
                "error_message": str(exc),
                "success": False,
            }
        rcode = str(step.get("rcode") or "").upper()
        error_kind = str(step.get("error_kind") or "").strip().lower()
        answer = step.get("answer") or []
        success = bool(rcode == "NOERROR" and answer)
        outcomes.append(
            {
                "server": server,
                "success": success,
                "rcode": rcode,
                "errorKind": error_kind,
                "latencyMs": step.get("latency_ms"),
                "answerCount": len(answer),
                "errorMessage": str(step.get("error_message") or "")[:200],
            }
        )
    successes = [item for item in outcomes if item["success"]]
    failures = [item for item in outcomes if not item["success"]]
    failure_kinds = set()
    for item in failures:
        kind = item.get("errorKind") or ""
        rcode = str(item.get("rcode") or "").upper()
        if kind in {"timeout", "timeouterror"} or rcode == "TIMEOUT":
            failure_kinds.add("timeout")
        elif kind in {"servfail", "connection_refused", "refused"} or rcode in {"SERVFAIL", "REFUSED"}:
            failure_kinds.add("service_error")
        else:
            failure_kinds.add("other")
    if successes:
        failure_mode = ""
    elif failure_kinds == {"timeout"}:
        failure_mode = "timeout"
    elif failure_kinds and failure_kinds.issubset({"service_error"}):
        failure_mode = "service_error"
    else:
        failure_mode = "unknown"
    distinct_servers = {item["server"] for item in outcomes if item.get("server")}
    evaluable = bool(outcomes) and (bool(successes) or len(distinct_servers) >= 2)
    return {
        "available": True,
        "evaluable": evaluable,
        "source": "rootServiceProbe",
        "reason": "" if evaluable else "insufficient_root_servers",
        "serverCount": len(distinct_servers),
        "successCount": len(successes),
        "failureCount": len(failures),
        "allFailed": bool(outcomes) and not successes,
        "failureMode": failure_mode,
        "outcomes": outcomes,
        "rawSummary": "root service probe: success=%s failure=%s mode=%s" % (len(successes), len(failures), failure_mode or "reachable"),
    }


def collect_tld_root_probe(tld, timeout=3, root_servers=None, transport="udp", max_servers=5):
    """向多台根服务器查询某个 TLD 的根区委派（<tld> NS/Glue）。

    专门用于检测"根区中顶级域委派被删除/篡改"：不依赖递归缓存和 TLD 服务器本身。
    """
    normalized = normalize_dns_name(tld)
    labels = [item for item in normalized.split(".") if item]
    tld_name = labels[-1] if labels else ""
    query_name = ("%s." % tld_name) if tld_name else ""
    roots = normalize_trace_root_servers(root_servers) or _trace_root_servers(query_name or ".")
    roots = roots[:max_servers]
    outcomes = []
    for server in roots:
        try:
            step = run_single_dns_query(
                query_name=query_name,
                record_type="NS",
                resolver_ip=server,
                timeout=timeout,
                transport=transport if str(transport or "").lower() in {"udp", "tcp"} else "udp",
                server_mode="resolver",
                edns=True,
                dnssec=False,
                recursion_desired=False,
            )
        except Exception as exc:
            step = {
                "rcode": "DNSERROR",
                "latency_ms": None,
                "answer": [],
                "authority": [],
                "additional": [],
                "error_kind": "dns_error",
                "error_message": str(exc),
                "success": False,
            }
        answer = step.get("answer") or []
        authority = step.get("authority") or []
        additional = step.get("additional") or []
        answer_ns = _extract_rr_values(answer, rrtype="NS")
        authority_ns = _extract_ns_from_authority(authority)
        ns_values = sorted(
            {
                normalize_dns_name(item)
                for item in list(answer_ns) + list(authority_ns)
                if normalize_dns_name(item)
            }
        )
        glue_map = _extract_glue_map(additional)
        glue_ips = sorted(
            {
                str(ip).strip()
                for values in glue_map.values()
                for ip in values
                if str(ip or "").strip()
            }
        )
        rcode = str(step.get("rcode") or "").upper()
        error_kind = str(step.get("error_kind") or "").strip().lower()
        if rcode in {"NOERROR", "NXDOMAIN"}:
            # NXDOMAIN 是根服务器对不存在/已删除 TLD 的正常权威应答，不应当作传输错误
            error_kind = ""
        success = bool(rcode == "NOERROR" and ns_values)
        outcomes.append(
            {
                "server": server,
                "success": success,
                "rcode": rcode,
                "errorKind": error_kind,
                "latencyMs": step.get("latency_ms"),
                "ns": ns_values,
                "glueIps": glue_ips,
                "answerCount": len(answer),
                "errorMessage": str(step.get("error_message") or "")[:200],
            }
        )
    server_set = {item["server"] for item in outcomes if item.get("server")}
    success_count = len([item for item in outcomes if item["success"]])
    failure_count = len(outcomes) - success_count
    responded = [
        item
        for item in outcomes
        if item.get("rcode") in {"NOERROR", "NXDOMAIN"} and not item.get("errorKind")
    ]
    observed_ns = sorted({name for item in outcomes for name in (item.get("ns") or [])})
    observed_glue = sorted({ip for item in outcomes for ip in (item.get("glueIps") or [])})
    failure_kinds = set()
    for item in outcomes:
        if item["success"]:
            continue
        kind = item.get("errorKind") or ""
        rcode = str(item.get("rcode") or "").upper()
        if kind in {"timeout", "timeouterror"} or rcode == "TIMEOUT":
            failure_kinds.add("timeout")
        elif rcode == "NXDOMAIN":
            failure_kinds.add("nxdomain")
        elif rcode == "REFUSED" or kind == "refused":
            failure_kinds.add("refused")
        elif kind in {"servfail", "connection_refused"} or rcode == "SERVFAIL":
            failure_kinds.add("service_error")
        else:
            failure_kinds.add("other")
    evaluable = bool(len({item["server"] for item in responded}) >= 2)
    reason = ""
    if not outcomes:
        reason = "missing_root_servers"
    elif not evaluable:
        reason = "insufficient_root_responses"
    return {
        "available": bool(outcomes),
        "evaluable": evaluable,
        "source": "tldRootProbe",
        "reason": reason,
        "tld": tld_name,
        "queryName": query_name,
        "serverCount": len(server_set),
        "successCount": success_count,
        "failureCount": failure_count,
        "respondedCount": len({item["server"] for item in responded}),
        "observedNs": observed_ns,
        "observedGlueIps": observed_glue,
        "failureKinds": sorted(failure_kinds),
        "outcomes": outcomes,
        "rawSummary": "tld root probe: tld=%s success=%s failure=%s responded=%s ns=%s glue=%s" % (
            tld_name,
            success_count,
            failure_count,
            len({item["server"] for item in responded}),
            ",".join(observed_ns[:6]),
            ",".join(observed_glue[:6]),
        ),
    }


def _rdap_vcard_fn(vcard):
    if not isinstance(vcard, (list, tuple)) or len(vcard) < 2:
        return ""
    for item in vcard[1] or []:
        if not isinstance(item, (list, tuple)) or len(item) < 4:
            continue
        if str(item[0] or "").lower() != "fn":
            continue
        value = item[3]
        if isinstance(value, (list, tuple)):
            return str(value[0] or "").strip()
        return str(value or "").strip()
    return ""


def collect_registration_info(domain, timeout=5):
    """通过 RDAP 查询主域注册信息（注册商、状态、注册 NS、到期时间），用于注册信息核查。"""
    domain = normalize_dns_name(domain)
    result = {
        "available": False,
        "domain": domain,
        "registrar": "",
        "registry": "",
        "statuses": [],
        "nsNames": [],
        "expiresAt": "",
        "reason": "",
        "rawSummary": "",
    }
    if not domain:
        result["reason"] = "missing_domain"
        return result
    url = "https://rdap.org/domain/%s" % domain
    try:
        response = httpx.get(
            url,
            timeout=min(max(float(timeout or 3), 1.0), 8.0),
            follow_redirects=True,
            headers={"Accept": "application/rdap+json, application/json", "User-Agent": "domain-risk-registration-check/1.0"},
        )
        if response.status_code != 200:
            result["reason"] = "http_%s" % response.status_code
            return result
        data = response.json()
        if not isinstance(data, dict):
            result["reason"] = "invalid_rdap_payload"
            return result
        registrar = ""
        for entity in data.get("entities") or []:
            if not isinstance(entity, dict):
                continue
            roles = {str(item).lower() for item in (entity.get("roles") or [])}
            if "registrar" in roles:
                registrar = _rdap_vcard_fn(entity.get("vcardArray")) or str(entity.get("handle") or "")
                if registrar:
                    break
        statuses = sorted({str(item).strip() for item in (data.get("status") or []) if str(item or "").strip()})
        ns_names = sorted(
            {
                normalize_dns_name((item or {}).get("ldhName") or "")
                for item in (data.get("nameservers") or [])
                if isinstance(item, dict) and normalize_dns_name((item or {}).get("ldhName") or "")
            }
        )
        expires_at = ""
        for event in data.get("events") or []:
            if not isinstance(event, dict):
                continue
            if str(event.get("eventAction") or "").lower() in {"expiration", "expiry"}:
                expires_at = str(event.get("eventDate") or "")
                break
        registry = str(data.get("port43") or data.get("handle") or "")
        result.update(
            {
                "available": bool(registrar or statuses or ns_names),
                "registrar": registrar,
                "registry": registry[:255],
                "statuses": statuses,
                "nsNames": ns_names,
                "expiresAt": expires_at[:64],
                "rawSummary": "registration: registrar=%s statuses=%s ns=%s" % (
                    registrar,
                    ",".join(statuses[:5]),
                    ",".join(ns_names[:5]),
                ),
            }
        )
        if not result["available"]:
            result["reason"] = "empty_rdap_info"
        return result
    except Exception as exc:
        result["reason"] = "%s: %s" % (type(exc).__name__, str(exc)[:120])
        return result


def collect_reverse_dns_validation(host_target, ips, resolver_ip, timeout=3, max_ips=3):
    """对目标解析 IP 做 PTR 反查及正向回查验证。"""
    host_target = normalize_dns_name(host_target)
    result = {
        "available": False,
        "host": host_target,
        "items": [],
        "ptrCount": 0,
        "mismatchCount": 0,
        "reason": "",
        "rawSummary": "",
    }
    ip_values = []
    for ip in ips or []:
        text = str(ip or "").strip()
        if is_ip(text) and text not in ip_values:
            ip_values.append(text)
    if not ip_values:
        result["reason"] = "missing_target_ips"
        return result
    host, port = split_dns_server(resolver_ip)
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = [host]
    resolver.port = port
    resolver.timeout = max(float(timeout or 3), 0.5)
    resolver.lifetime = max(float(timeout or 3), 0.5)
    matched_count = 0
    for ip in ip_values[: max(1, int(max_ips or 3))]:
        item = {"ip": ip, "ptrNames": [], "forwardIps": [], "matched": False, "error": ""}
        try:
            reverse_name = dns.reversename.from_address(ip).to_text()
            answer = _dnspython_resolve(resolver, reverse_name, "PTR")
            ptr_names = []
            for rr in answer:
                value = normalize_dns_name(rr.to_text())
                if value and value not in ptr_names:
                    ptr_names.append(value)
            item["ptrNames"] = ptr_names
            forward_ips = []
            for ptr in ptr_names[:2]:
                for rrtype in ("A", "AAAA"):
                    try:
                        fwd = _dnspython_resolve(resolver, ptr, rrtype)
                    except Exception:
                        continue
                    for rr in fwd:
                        value = str(rr.to_text() or "").strip()
                        if is_ip(value) and value not in forward_ips:
                            forward_ips.append(value)
            item["forwardIps"] = forward_ips
            item["matched"] = any(
                ptr == host_target or host_target.endswith("." + ptr) or ptr.endswith("." + host_target)
                for ptr in ptr_names
            ) or (not ptr_names)
            if ptr_names and item["matched"]:
                matched_count += 1
        except Exception as exc:
            item["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:100])
        result["items"].append(item)
    ptr_count = len([item for item in result["items"] if item.get("ptrNames")])
    mismatch_count = len([item for item in result["items"] if item.get("ptrNames") and not item.get("matched")])
    result.update(
        {
            "available": bool(result["items"]),
            "ptrCount": ptr_count,
            "mismatchCount": mismatch_count,
            "rawSummary": "reverse dns: ips=%s ptr=%s mismatch=%s" % (len(result["items"]), ptr_count, mismatch_count),
        }
    )
    return result


def _parse_edns_options(response):
    parsed = []
    try:
        options = getattr(response, "options", ()) or ()
    except Exception:
        options = ()
    for option in options:
        code = getattr(option, "otype", None)
        if code is None:
            code = getattr(option, "code", None)
        try:
            code = int(code)
        except Exception:
            continue
        try:
            wire = option.to_wire() if hasattr(option, "to_wire") else b""
        except Exception:
            wire = b""
        if isinstance(wire, str):
            wire = wire.encode("utf-8", "ignore")
        item = {
            "optionCode": code,
            "dataLength": len(wire or b""),
            "rawHex": (wire or b"").hex(),
        }
        if code == 3:
            text = (wire or b"").decode("utf-8", "ignore").strip("\x00")
            item["nsid"] = text or (wire or b"").hex()
        if code == 15 and len(wire or b"") >= 2:
            info_code = int.from_bytes(wire[:2], "big")
            text = wire[2:].decode("utf-8", "ignore")
            item["infoCode"] = info_code
            item["text"] = text
        if code == 18:
            item["reportChannelRaw"] = (wire or b"").decode("utf-8", "ignore")
        parsed.append(item)
    return parsed


def _dns_query_with_ip_ttl(query_name, record_type, server_ip, timeout, ttl):
    import socket
    query = dns.message.make_query(query_name, dns.rdatatype.from_text(record_type))
    wire = query.to_wire()
    server, port = split_dns_server(server_ip)
    family = socket.AF_INET6 if ":" in str(server) else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    try:
        sock.settimeout(max(float(timeout or 2), 0.3))
        if family == socket.AF_INET:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, max(1, int(ttl)))
        else:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, max(1, int(ttl)))
        sock.sendto(wire, (server, port))
        data, _addr = sock.recvfrom(4096)
        response = dns.message.from_wire(data)
        if response.id != query.id:
            return None
        try:
            response._probe_source_ip = str(_addr[0]) if _addr else ""
        except Exception:
            pass
        return response
    except Exception:
        return None
    finally:
        try:
            sock.close()
        except Exception:
            pass


def detect_ttl_path_hijack(target_ip, query_name=".", record_type="A", timeout=2, max_ttl=64):
    """基于定制 TTL 请求包二分探测解析路径劫持。"""
    result = {
        "available": False,
        "targetIp": str(target_ip or ""),
        "queryName": str(query_name or "."),
        "recordType": str(record_type or "A").upper(),
        "realHopCount": None,
        "responseHopCount": None,
        "hijacked": False,
        "hijackHop": None,
        "probes": [],
        "reason": "",
    }
    if not target_ip or not is_ip(str(target_ip).strip()):
        result["reason"] = "invalid_target_ip"
        return result
    target_ip = str(target_ip).strip()
    real_hops = None
    try:
        system = platform.system().lower()
        cmd = ["ping", "-c", "1", "-W", str(max(1, int(timeout))), target_ip] if system != "windows" else ["ping", "-n", "1", "-w", str(int(timeout * 1000)), target_ip]
        completed = subprocess.run(cmd, capture_output=True, text=True, timeout=int(timeout) + 3)
        match = TTL_RE.search((completed.stdout or "") + "\n" + (completed.stderr or ""))
        if match:
            response_ttl = int(match.group(1))
            max_value = 128 if response_ttl > 64 else 64
            real_hops = max(1, max_value - response_ttl)
    except Exception:
        real_hops = None
    if not real_hops:
        # 无法通过 ping TTL 估算真实跳数时，不能把任何较早的应答直接当成劫持
        result["reason"] = "target_hop_unknown"
        return result
    result["realHopCount"] = real_hops
    result["available"] = True
    low, high = 1, max(1, real_hops - 2)
    response_hop = None
    probes = []
    while low <= high and len(probes) < 10:
        mid = (low + high) // 2
        response = _dns_query_with_ip_ttl(query_name, record_type, target_ip, timeout, mid)
        received = False
        if response is not None:
            try:
                source_ip = str(getattr(response, "_probe_source_ip", "") or "").strip()
                if source_ip and source_ip == target_ip:
                    # 应答就来自目标 IP 本身（例如目标主机自身运行 DNS 服务），属于到达目标后的正常应答
                    received = False
                else:
                    received = response.rcode() == dns.rcode.NOERROR and bool(response.answer)
            except Exception:
                received = False
        probes.append({"sendTtl": mid, "responseReceived": received})
        if received:
            response_hop = mid
            high = mid - 1
        else:
            low = mid + 1
    result["probes"] = probes
    result["responseHopCount"] = response_hop
    if response_hop is not None and response_hop <= real_hops - 2:
        result["hijacked"] = True
        result["hijackHop"] = response_hop
        result["reason"] = "early_dns_response_before_target"
    else:
        result["reason"] = "normal_path"
    return result


def collect_root_mirror_info(root_servers=None, timeout=2, max_servers=5):
    """通过 EDNS NSID 查询识别根服务器镜像标识并聚类定位线索。"""
    roots = normalize_trace_root_servers(root_servers) or _trace_root_servers(".")
    roots = roots[:max_servers]
    servers = []
    clusters = {}
    for server in roots:
        item = {
            "server": server,
            "reachable": False,
            "nsid": "",
            "nsidHex": "",
            "latencyMs": None,
            "error": "",
        }
        try:
            option_cls = getattr(getattr(dns, "edns", None), "OptionType", None)
            nsid_code = int(getattr(option_cls, "NSID", 3) or 3)
            try:
                option = dns.edns.GenericOption(nsid_code, b"")
            except Exception:
                option = None
            try:
                query = dns.message.make_query(".", "NS", use_edns=0, options=[option] if option is not None else None)
            except TypeError:
                query = dns.message.make_query(".", "NS", use_edns=0)
                if option is not None:
                    try:
                        if hasattr(query, "options") and isinstance(getattr(query, "options"), list):
                            query.options.append(option)
                        else:
                            query.use_edns(0, 0, 1232, options=[option])
                    except Exception:
                        pass
            host, port = split_dns_server(server)
            started = time.time()
            response = dns.query.udp(query, host, timeout=max(float(timeout or 2), 0.3), port=port)
            item["latencyMs"] = round((time.time() - started) * 1000, 2)
            item["reachable"] = True
            for option in _parse_edns_options(response):
                if option.get("optionCode") == 3:
                    item["nsidHex"] = option.get("rawHex") or ""
                    item["nsid"] = option.get("nsid") or item["nsidHex"]
                    break
        except Exception as exc:
            item["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:100])
        servers.append(item)
        if item["nsid"]:
            clusters.setdefault(item["nsid"], []).append(server)
    return {
        "available": bool(servers),
        "servers": servers,
        "clusters": [{"nsid": nsid, "servers": values} for nsid, values in sorted(clusters.items())],
        "reason": "" if servers else "missing_root_servers",
        "rawSummary": "root mirror: servers=%s clusters=%s" % (len(servers), len(clusters)),
    }


def execute_http_probe(target, options, region=None, node=None):
    method = str(options.get("method", "GET")).upper()
    timeout = float(options.get("timeout", 10))
    follow_redirects = bool(options.get("follow_redirects", True))
    verify = bool(options.get("verify_tls", True))
    parsed = urlparse(target)
    started = time.time()
    raw_payload = {
        "region": getattr(region, "code", ""),
        "node": getattr(node, "code", ""),
        "method": method,
        "timeout": timeout,
    }
    try:
        with httpx.Client(timeout=timeout, follow_redirects=follow_redirects, verify=verify) as client:
            response = client.request(method, target)
        total_ms = round((time.time() - started) * 1000, 2)
        tls_info = {
            "scheme": parsed.scheme or "https",
            "http_version": response.http_version,
            "is_https": str(response.url).startswith("https://"),
        }
        raw_payload.update(
            {
                "final_url": str(response.url),
                "headers": normalize_headers(response.headers),
            }
        )
        return {
            "success": response.is_success,
            "status": "success" if response.is_success else "failed",
            "resolved_target": str(response.url),
            "latency_ms": total_ms,
            "error_code": "" if response.is_success else "http_status_error",
            "error_message": "" if response.is_success else "HTTP 返回状态异常",
            "raw_payload": raw_payload,
            "detail": {
                "url": str(response.url),
                "method": method,
                "http_status": response.status_code,
                "dns_ms": None,
                "connect_ms": None,
                "ttfb_ms": total_ms,
                "total_ms": total_ms,
                "redirect_count": len(response.history),
                "body_size": len(response.content),
                "response_headers_text": json.dumps(normalize_headers(response.headers), ensure_ascii=False),
                "tls_info_text": json.dumps(tls_info, ensure_ascii=False),
            },
        }
    except httpx.TimeoutException as exc:
        return build_failed_result("http_timeout", str(exc), raw_payload)
    except httpx.HTTPError as exc:
        return build_failed_result("http_error", str(exc), raw_payload)


def execute_ping_probe(target, options, region=None, node=None):
    host_target = resolve_probe_host(target)
    count = int(options.get("count", 4))
    timeout = int(options.get("timeout", 2))
    system = platform.system().lower()
    if system == "windows":
        command = ["ping", "-n", str(count), "-w", str(timeout * 1000), host_target]
    else:
        command = ["ping", "-c", str(count), "-W", str(timeout), host_target]

    started = time.time()
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=(count * timeout) + 5)
        total_ms = round((time.time() - started) * 1000, 2)
        raw_output = (result.stdout or "") + ("\n" + result.stderr if result.stderr else "")
        ttl_match = TTL_RE.search(raw_output)
        ttl = int(ttl_match.group(1)) if ttl_match else None
        parser = pingparsing.PingParsing()
        stats = parser.parse(result.stdout or "").as_dict()
        transmitted = int(stats.get("packet_transmit") or 0)
        received = int(stats.get("packet_receive") or 0)
        loss = float(stats.get("packet_loss_rate") or 100)
        avg = stats.get("rtt_avg")
        min_ms = stats.get("rtt_min")
        max_ms = stats.get("rtt_max")
        mdev_ms = stats.get("rtt_mdev")

        fallback_stats = parse_ping_output(raw_output)
        if fallback_stats:
            transmitted = fallback_stats["sent"]
            received = fallback_stats["received"]
            loss = fallback_stats["loss_pct"]
            min_ms = fallback_stats["min_ms"]
            avg = fallback_stats["avg_ms"]
            max_ms = fallback_stats["max_ms"]
        success = received > 0 and result.returncode == 0
        raw_payload = {
            "command": command,
            "stdout": result.stdout,
            "stderr": result.stderr,
        }
        return {
            "success": success,
            "status": "success" if success else "failed",
            "resolved_target": host_target,
            "latency_ms": avg if avg is not None else total_ms,
            "error_code": "" if success else "ping_failed",
            "error_message": "" if success else "PING 执行失败",
            "raw_payload": raw_payload,
            "detail": {
                "sent_count": transmitted,
                "recv_count": received,
                "loss_pct": loss,
                "min_ms": min_ms,
                "avg_ms": avg,
                "max_ms": max_ms,
                "mdev_ms": mdev_ms,
                "ttl": ttl,
                "raw_output_text": raw_output,
            },
        }
    except subprocess.TimeoutExpired as exc:
        return build_failed_result("ping_timeout", str(exc), {"command": command})
    except FileNotFoundError:
        return build_failed_result("ping_missing", "当前环境缺少 ping 命令", {"command": command})
    except Exception as exc:
        return build_failed_result("ping_error", str(exc), {"command": command})


def execute_dns_probe(target, options, region=None, node=None):
    host_target = resolve_probe_host(target)
    cleaned = clean_dns_probe_options(host_target, options)
    resolver_ip = cleaned["resolver"]
    raw_payload = {
        "resolver_ip": resolver_ip,
        "record_type": cleaned["record_type"],
        "query_plan": cleaned["query_plan"],
        "region": getattr(region, "code", ""),
        "node": getattr(node, "code", ""),
    }
    started_at = timezone_now()
    primary = None
    records = []
    raw_output_parts = []
    unique_ip_set = set()
    ns_name_list = set()
    ns_glue_ip_list = set()
    soa_mname = ""
    soa_serial = ""
    wildcard_hit = False
    random_label_value = ""
    step_outcomes = []
    axfr_success = False
    axfr_record_count = 0
    axfr_zone_hash = ""
    resolution_trace = None
    root_service_probe = None
    tld_root_probe = None
    registration_info = None
    reverse_dns_validation = None
    ttl_path_hijack = None
    root_mirror_info = None
    edns_options = []
    delegation_baseline_payload = None
    flags_delegation_chain = None
    dnssec_validation = None
    authority_method_evidence = []

    for step_index, step in enumerate(cleaned["query_plan"], start=1):
        for repeat_index in range(1, step["repeat_count"] + 1):
            query_name = step["query_name"]
            if step.get("random_label"):
                random_label_value = "np-%s" % int(time.time() * 1000)
                query_name = "%s.%s" % (random_label_value, query_name)
            step_result = run_single_dns_query(
                query_name=query_name,
                record_type=step["record_type"],
                resolver_ip=resolver_ip,
                timeout=cleaned["timeout"],
                transport=step["transport"],
                server_mode=step["server_mode"],
                edns=step["edns"],
                dnssec=step["dnssec"],
            )
            for option in step_result.get("edns_options") or []:
                if option not in edns_options:
                    edns_options.append(option)
            raw_output_parts.append(step_result["raw_output"])
            step_records = []
            step_records.extend(
                build_records_from_section(
                    step_result["answer"],
                    "answer",
                    step_index,
                    repeat_index,
                    query_name,
                    step["record_type"],
                    step["transport"],
                    step["server_mode"],
                )
            )
            step_records.extend(
                build_records_from_section(
                    step_result["authority"],
                    "authority",
                    step_index,
                    repeat_index,
                    query_name,
                    step["record_type"],
                    step["transport"],
                    step["server_mode"],
                )
            )
            step_records.extend(
                build_records_from_section(
                    step_result["additional"],
                    "additional",
                    step_index,
                    repeat_index,
                    query_name,
                    step["record_type"],
                    step["transport"],
                    step["server_mode"],
                )
            )
            records.extend(step_records)
            step_outcomes.append(
                {
                    "step_index": step_index,
                    "repeat_index": repeat_index,
                    "query_name": query_name,
                    "record_type": step["record_type"],
                    "transport": step["transport"],
                    "server_mode": step["server_mode"],
                    "rcode": step_result.get("rcode") or "",
                    "success": bool(step_result.get("success")),
                    "error_kind": step_result.get("error_kind") or "",
                    "error_message": step_result.get("error_message") or "",
                }
            )
            if primary is None:
                primary = step_result
            for item in step_records:
                if item["rrtype"] in {"A", "AAAA"} and item["section"] == "answer" and normalize_dns_name(item["rrname"]) == normalize_dns_name(query_name):
                    unique_ip_set.add(item["rrvalue"])
                if item["rrtype"] == "NS" and normalize_dns_name(item["rrname"]) == normalize_dns_name(infer_zone_domain(query_name)):
                    ns_name_list.add(item["rrvalue"])
                if item["rrtype"] in {"A", "AAAA"} and item["section"] == "additional":
                    ns_glue_ip_list.add(item["rrvalue"])
                if item["rrtype"] == "SOA":
                    values = item["rrvalue"].split()
                    if values:
                        soa_mname = values[0].rstrip(".")
                    if len(values) > 2:
                        soa_serial = values[2]
            if step.get("random_label") and step_result["answer"]:
                wildcard_hit = True
            if step["record_type"] == "AXFR":
                axfr_success = step_result["rcode"] == "NOERROR" and bool(step_result["answer"])
                axfr_record_count = len(step_result["answer"])
                axfr_zone_hash = sha256("\n".join(step_result["answer"]).encode("utf-8")).hexdigest() if step_result["answer"] else ""

    if cleaned.get("trace_resolution_path"):
        resolution_trace = trace_resolution_path(
            host_target,
            record_type=cleaned["record_type"] if cleaned["record_type"] not in {"AXFR"} else "A",
            timeout=cleaned["timeout"],
            root_servers=cleaned.get("trace_root_servers") or None,
            resolver_ip=resolver_ip,
            max_hops=cleaned.get("trace_max_hops") or 8,
            max_ns_per_hop=cleaned.get("trace_max_ns_per_hop") or 3,
            transport=cleaned.get("trace_transport") or "udp",
        )
        if resolution_trace.get("rawSummary"):
            raw_output_parts.append(";; RESOLUTION TRACE\n%s" % resolution_trace["rawSummary"])
        delegation_zone_domain = cleaned.get("zone_domain") or infer_zone_domain(host_target, fallback=host_target)
        trace_hops_for_chain = list((resolution_trace or {}).get("hops") or [])
        delegation_chain = _build_delegation_chain({"hops": trace_hops_for_chain}, zone_domain=delegation_zone_domain)
        existing_delegation_zones = {item.get("zone") for item in delegation_chain}
        extra_delegation_hops = []
        for candidate_zone in _delegation_candidate_zones(host_target, delegation_zone_domain):
            if candidate_zone in existing_delegation_zones:
                continue
            ns_step = run_single_dns_query(
                query_name=candidate_zone,
                record_type="NS",
                resolver_ip=resolver_ip,
                timeout=min(float(cleaned["timeout"] or 3), 3.0),
                transport=cleaned["transport"],
                server_mode="resolver",
                edns=True,
                dnssec=False,
            )
            if str(ns_step.get("error_kind") or "").strip() or str(ns_step.get("rcode") or "").upper() != "NOERROR":
                if cleaned["transport"] == "tcp":
                    try:
                        udp_ns_step = run_single_dns_query(
                            query_name=candidate_zone,
                            record_type="NS",
                            resolver_ip=resolver_ip,
                            timeout=min(float(cleaned["timeout"] or 3), 3.0),
                            transport="udp",
                            server_mode="resolver",
                            edns=True,
                            dnssec=False,
                        )
                        if not str(udp_ns_step.get("error_kind") or "").strip() and str(udp_ns_step.get("rcode") or "").upper() == "NOERROR":
                            ns_step = udp_ns_step
                    except Exception:
                        pass
            ns_owner = (
                _extract_ns_owner(ns_step.get("answer") or [])
                or _extract_ns_owner(ns_step.get("authority") or [])
                or candidate_zone
            )
            ns_values = _extract_rr_values(ns_step.get("answer") or [], rrtype="NS") + _extract_ns_from_authority(ns_step.get("authority") or [])
            normalized_ns_values = sorted(
                {normalize_dns_name(value) for value in ns_values if normalize_dns_name(value)}
            )
            if not normalized_ns_values:
                continue
            glue_map = _extract_glue_map(ns_step.get("additional") or [])
            # 递归 NS 应答通常不带 additional glue；补查 NS 主机 A 记录，供 Glue 基线比对使用
            for ns_name in normalized_ns_values[:4]:
                if ns_name in glue_map and glue_map.get(ns_name):
                    continue
                try:
                    a_step = run_single_dns_query(
                        query_name=ns_name,
                        record_type="A",
                        resolver_ip=resolver_ip,
                        timeout=min(float(cleaned["timeout"] or 3), 2.0),
                        transport=cleaned["transport"],
                        server_mode="resolver",
                        edns=True,
                        dnssec=False,
                    )
                except Exception:
                    continue
                values = [str(item).strip() for item in _extract_rr_values(a_step.get("answer") or [], rrtype="A") if str(item or "").strip()]
                if values:
                    glue_map[ns_name] = values
            extra_delegation_hops.append(
                {
                    "role": "delegation",
                    "server": resolver_ip,
                    "rcode": ns_step.get("rcode") or "NOERROR",
                    "errorKind": ns_step.get("error_kind") or "",
                    "nsOwner": ns_owner,
                    "ns": normalized_ns_values,
                    "answerNs": sorted(_extract_rr_values(ns_step.get("answer") or [], rrtype="NS")),
                    "glueMap": glue_map,
                }
            )
        if extra_delegation_hops:
            delegation_chain = _build_delegation_chain(
                {"hops": trace_hops_for_chain + extra_delegation_hops},
                zone_domain=delegation_zone_domain,
            )
        if delegation_chain:
            flags_delegation_chain = delegation_chain
        root_service_probe = collect_root_service_probe(
            host_target,
            timeout=cleaned["timeout"],
            root_servers=cleaned.get("trace_root_servers") or None,
            transport=cleaned.get("trace_transport") or "udp",
        )
        if root_service_probe.get("rawSummary"):
            raw_output_parts.append(";; ROOT SERVICE PROBE\n%s" % root_service_probe["rawSummary"])
        if cleaned.get("capture_delegation_baseline"):
            delegation_ns = set()
            delegation_glue = set()
            for hop in resolution_trace.get("hops") or []:
                if str(hop.get("role") or "") != "tld":
                    continue
                for name in hop.get("ns") or []:
                    normalized = normalize_dns_name(name)
                    if normalized:
                        delegation_ns.add(normalized)
                for ip in hop.get("glueIps") or []:
                    if str(ip or "").strip():
                        delegation_glue.add(str(ip).strip())
            for ns_name in sorted(delegation_ns)[:6]:
                for rrtype in ("A", "AAAA"):
                    if rrtype == "AAAA" and not ipv6_route_available():
                        continue
                    try:
                        ns_result = run_single_dns_query(
                            query_name=ns_name,
                            record_type=rrtype,
                            resolver_ip=resolver_ip,
                            timeout=min(float(cleaned["timeout"] or 3), 3.0),
                            transport=cleaned["transport"],
                            server_mode="resolver",
                            edns=True,
                            dnssec=False,
                        )
                    except Exception:
                        continue
                    for value in _extract_rr_values(ns_result.get("answer") or [], rrtype=rrtype):
                        if str(value or "").strip():
                            delegation_glue.add(str(value).strip())
            if delegation_ns or delegation_glue:
                delegation_baseline_payload = {
                    "nsNames": sorted(delegation_ns),
                    "glueIps": sorted(delegation_glue),
                }
        if cleaned.get("collect_dnssec_validation"):
            dnssec_zone = cleaned.get("zone_domain") or infer_zone_domain(host_target, fallback=host_target)
            dnssec_resolvers = [resolver_ip] + list(cleaned.get("dnssec_resolvers") or [])
            dnssec_validation = _get_or_compute_method_evidence(
                (
                    "dnssec_validation",
                    dnssec_zone,
                    resolver_ip,
                    cleaned["timeout"],
                    cleaned["transport"],
                    tuple(dnssec_resolvers),
                ),
                lambda: collect_dnssec_validation(
                    dnssec_zone,
                    resolver_ip=resolver_ip,
                    timeout=cleaned["timeout"],
                    transport=cleaned["transport"],
                    resolvers=dnssec_resolvers,
                ),
            )
            if dnssec_validation and dnssec_validation.get("status"):
                raw_output_parts.append(";; DNSSEC\nstatus=%s reasons=%s" % (
                    dnssec_validation.get("status"),
                    ",".join(dnssec_validation.get("reasons") or [])[:200],
                ))
        if cleaned.get("authority_method_analysis"):
            authority_target = _first_authority_target(resolution_trace)
            terminal_ip = str(authority_target.get("targetIp") or "").strip()
            sample_count = cleaned.get("latency_sample_count") or 5
            if terminal_ip:
                latency_evidence = _get_or_compute_method_evidence(
                    ("latency_distribution_analysis", terminal_ip, cleaned["timeout"], sample_count, cleaned.get("latency_transport") or "udp"),
                    lambda: collect_authority_latency_distribution(
                        host_target,
                        cleaned["record_type"],
                        authority_target,
                        cleaned["timeout"],
                        sample_count,
                        cleaned.get("latency_transport") or "udp",
                    ),
                )
            else:
                latency_evidence = collect_authority_latency_distribution(
                    host_target,
                    cleaned["record_type"],
                    authority_target,
                    cleaned["timeout"],
                    sample_count,
                    cleaned.get("latency_transport") or "udp",
                )
            latency_evidence["targetName"] = authority_target.get("targetName") or latency_evidence.get("targetName") or ""
            authority_method_evidence = [latency_evidence]
            route_evidence = None
            if cleaned.get("route_path_analysis", True):
                route_max_hops = cleaned.get("route_max_hops") or 16
                if terminal_ip:
                    route_evidence = _get_or_compute_method_evidence(
                        ("route_path_analysis", terminal_ip, cleaned["timeout"], route_max_hops),
                        lambda: collect_authority_route_path(authority_target, cleaned["timeout"], route_max_hops),
                    )
                else:
                    route_evidence = collect_authority_route_path(authority_target, cleaned["timeout"], route_max_hops)
                route_evidence["targetName"] = authority_target.get("targetName") or route_evidence.get("targetName") or ""
                authority_method_evidence.append(route_evidence)
            if latency_evidence.get("summary"):
                raw_output_parts.append(";; LATENCY DISTRIBUTION\n%s" % latency_evidence["summary"])
            if route_evidence and route_evidence.get("summary"):
                raw_output_parts.append(";; ROUTE PATH\n%s" % route_evidence["summary"])

    if cleaned.get("collect_tld_root_probe", cleaned.get("compare_with_trust", False)):
        zone_domain = cleaned.get("zone_domain") or infer_zone_domain(host_target, fallback=host_target)
        tld_labels = [item for item in normalize_dns_name(zone_domain).split(".") if item]
        tld_name = tld_labels[-1] if tld_labels else ""
        if tld_name:
            roots = cleaned.get("tld_root_servers") or cleaned.get("trace_root_servers") or None
            transport = cleaned.get("trace_transport") or "udp"
            cache_key = ("tld_root_probe", tld_name, tuple(roots or []), float(cleaned["timeout"]), transport)
            tld_root_probe = _get_or_compute_method_evidence(
                cache_key,
                lambda: collect_tld_root_probe(
                    tld_name,
                    timeout=cleaned["timeout"],
                    root_servers=roots,
                    transport=transport,
                ),
            )
            if tld_root_probe.get("rawSummary"):
                raw_output_parts.append(";; TLD ROOT PROBE\n%s" % tld_root_probe["rawSummary"])

    if cleaned.get("collect_registration_info", cleaned.get("compare_with_trust", False)):
        zone_domain = cleaned.get("zone_domain") or infer_zone_domain(host_target, fallback=host_target)
        if zone_domain:
            registration_info = _get_or_compute_method_evidence(
                ("registration_info", zone_domain, min(float(cleaned["timeout"] or 3), 5.0)),
                lambda: collect_registration_info(zone_domain, timeout=min(float(cleaned["timeout"] or 3), 5.0)),
            )
            if registration_info and registration_info.get("rawSummary"):
                raw_output_parts.append(";; REGISTRATION INFO\n%s" % registration_info["rawSummary"])

    if cleaned.get("collect_reverse_dns_validation", cleaned.get("compare_with_trust", False)):
        reverse_ips = sorted(unique_ip_set)
        if not reverse_ips and primary and primary.get("resolved_ips"):
            reverse_ips = sorted({str(ip).strip() for ip in primary.get("resolved_ips") or [] if str(ip or "").strip()})
        if reverse_ips:
            reverse_dns_validation = collect_reverse_dns_validation(
                host_target,
                reverse_ips,
                resolver_ip,
                timeout=min(float(cleaned["timeout"] or 3), 3.0),
            )
            if reverse_dns_validation.get("rawSummary"):
                raw_output_parts.append(";; REVERSE DNS\n%s" % reverse_dns_validation["rawSummary"])

    if cleaned.get("collect_ttl_path_hijack", cleaned.get("compare_with_trust", False)):
        ttl_target = cleaned.get("ttl_path_target_ip") or (sorted(unique_ip_set)[0] if unique_ip_set else "") or resolver_ip
        if ttl_target:
            ttl_path_hijack = detect_ttl_path_hijack(
                ttl_target,
                query_name=host_target,
                record_type=cleaned["record_type"] if cleaned["record_type"] != "AXFR" else "A",
                timeout=min(float(cleaned["timeout"] or 3), 2.0),
            )
            if ttl_path_hijack.get("available"):
                raw_output_parts.append(";; TTL PATH HIJACK\n%s" % (ttl_path_hijack.get("reason") or ""))

    if cleaned.get("collect_root_mirror_info", cleaned.get("compare_with_trust", False)):
        root_mirror_info = _get_or_compute_method_evidence(
            ("root_mirror_info", tuple(cleaned.get("trace_root_servers") or []) or tuple(_trace_root_servers(host_target)), min(float(cleaned["timeout"] or 3), 2.0)),
            lambda: collect_root_mirror_info(
                root_servers=cleaned.get("trace_root_servers") or None,
                timeout=min(float(cleaned["timeout"] or 3), 2.0),
            ),
        )
        if root_mirror_info.get("rawSummary"):
            raw_output_parts.append(";; ROOT MIRROR\n%s" % root_mirror_info["rawSummary"])

    finished_at = timezone_now()
    primary = primary or {
        "rcode": "DNSERROR",
        "latency_ms": None,
        "answer": [],
        "authority": [],
        "additional": [],
        "resolved_ips": [],
        "cname_chain": [],
        "error_kind": "dns_error",
        "error_message": "未获取到 DNS 结果",
        "flags": {},
        "raw_output": "",
        "success": False,
    }
    raw_payload["records"] = records
    raw_payload["resolution_trace"] = resolution_trace
    raw_payload["authority_method_evidence"] = authority_method_evidence
    success = bool(primary["answer"]) and primary["rcode"] == "NOERROR"
    failure_confirmation_payload = None
    primary_error_kind = str(primary.get("error_kind") or "").lower()
    primary_rcode = str(primary.get("rcode") or "").upper()
    if not success and (
        primary_error_kind in {"timeout", "servfail", "connection_refused"}
        or primary_rcode in {"TIMEOUT", "SERVFAIL", "REFUSED"}
    ):
        confirmation_candidates = []
        for item in cleaned.get("confirmation_resolvers") or []:
            candidate = str(item or "").strip()
            if candidate and candidate != resolver_ip and candidate not in confirmation_candidates:
                confirmation_candidates.append(candidate)
                break
        if resolver_ip and resolver_ip not in confirmation_candidates:
            confirmation_candidates.append(resolver_ip)
        confirmation_outcomes = []
        for server in confirmation_candidates[:2]:
            try:
                confirm_result = run_single_dns_query(
                    query_name=host_target,
                    record_type=cleaned["record_type"] if cleaned["record_type"] != "AXFR" else "A",
                    resolver_ip=server,
                    timeout=cleaned["timeout"],
                    transport=cleaned["transport"],
                    server_mode=cleaned["server_mode"],
                    edns=cleaned["edns"],
                    dnssec=cleaned["dnssec"],
                )
            except Exception as exc:
                confirm_result = {
                    "success": False,
                    "rcode": "DNSERROR",
                    "error_kind": "dns_error",
                    "error_message": str(exc),
                }
            confirmation_outcomes.append(
                {
                    "resolver": server,
                    "success": bool(confirm_result.get("success")),
                    "rcode": str(confirm_result.get("rcode") or ""),
                    "error_kind": str(confirm_result.get("error_kind") or ""),
                    "error_message": str(confirm_result.get("error_message") or "")[:200],
                }
            )
        if confirmation_outcomes:
            failure_confirmation_payload = {
                "attempted": True,
                "allFailed": all(not item.get("success") for item in confirmation_outcomes),
                "outcomes": confirmation_outcomes,
            }
    result_confirmation_payload = None
    if primary_rcode in {"NXDOMAIN", "REFUSED"} or (primary_rcode == "NOERROR" and not primary["answer"]):
        alt_candidates = []
        for item in cleaned.get("confirmation_resolvers") or []:
            candidate = str(item or "").strip()
            if candidate and candidate != resolver_ip and candidate not in alt_candidates:
                alt_candidates.append(candidate)
        result_outcomes = []
        for server in alt_candidates[:2]:
            try:
                confirm_result = run_single_dns_query(
                    query_name=host_target,
                    record_type=cleaned["record_type"] if cleaned["record_type"] != "AXFR" else "A",
                    resolver_ip=server,
                    timeout=cleaned["timeout"],
                    transport=cleaned["transport"],
                    server_mode=cleaned["server_mode"],
                    edns=cleaned["edns"],
                    dnssec=cleaned["dnssec"],
                )
            except Exception as exc:
                confirm_result = {
                    "success": False,
                    "rcode": "DNSERROR",
                    "answer": [],
                    "error_kind": "dns_error",
                    "error_message": str(exc),
                }
            result_outcomes.append(
                {
                    "resolver": server,
                    "success": bool(confirm_result.get("success")),
                    "rcode": str(confirm_result.get("rcode") or ""),
                    "answer_count": len(confirm_result.get("answer") or []),
                    "error_kind": str(confirm_result.get("error_kind") or ""),
                    "error_message": str(confirm_result.get("error_message") or "")[:200],
                }
            )
        if result_outcomes:
            result_confirmation_payload = {
                "attempted": True,
                "outcomes": result_outcomes,
            }
    flags = dict(primary.get("flags") or {})
    if step_outcomes:
        flags["stepOutcomes"] = step_outcomes
    if resolution_trace:
        flags["resolutionTrace"] = resolution_trace
    if root_service_probe:
        flags["rootServiceProbe"] = root_service_probe
    if tld_root_probe:
        flags["tldRootProbe"] = tld_root_probe
    if registration_info:
        flags["registrationInfo"] = registration_info
    if reverse_dns_validation:
        flags["reverseDnsValidation"] = reverse_dns_validation
    if ttl_path_hijack:
        flags["ttlPathHijack"] = ttl_path_hijack
    if root_mirror_info:
        flags["rootMirrorInfo"] = root_mirror_info
    if edns_options:
        flags["ednsOptions"] = edns_options
        flags["extendedDnsErrors"] = [item for item in edns_options if item.get("optionCode") == 15]
        flags["reportChannels"] = [item for item in edns_options if item.get("optionCode") == 18]
    if result_confirmation_payload:
        flags["resultConfirmation"] = result_confirmation_payload
    if delegation_baseline_payload:
        flags["delegationBaseline"] = delegation_baseline_payload
    if flags_delegation_chain:
        flags["delegationChain"] = flags_delegation_chain
    if dnssec_validation:
        flags["dnssecValidation"] = dnssec_validation
    if failure_confirmation_payload:
        flags["failureConfirmation"] = failure_confirmation_payload
    if authority_method_evidence:
        for item in authority_method_evidence:
            if item.get("methodCode") == "latency_distribution_analysis":
                flags["latencyDistribution"] = item
            if item.get("methodCode") == "route_path_analysis":
                flags["routePath"] = item
    observation_payload = {
        "fqdn": host_target,
        # 任务指定的信任主机 id：同名主机可能分属不同环境，判定要记在这台主机上
        "host_id": options.get("hostId"),
        "zone_domain": cleaned["zone_domain"],
        "resolver_ip": resolver_ip,
        "server_mode": primary.get("server_mode") or cleaned["server_mode"],
        "compare_with_trust": cleaned["compare_with_trust"],
        "region_code": getattr(region, "code", ""),
        "node_code": getattr(node, "code", ""),
        "status": "success" if success else "failed",
        "started_at": started_at,
        "finished_at": finished_at,
        "latency_ms": primary["latency_ms"],
        "rcode": primary["rcode"],
        "error_code": "" if success else "dns_failed",
        "error_kind": primary.get("error_kind", ""),
        "query_plan": cleaned["query_plan"],
        "raw_output": "\n\n".join([item for item in raw_output_parts if item]).strip(),
        "flags": flags,
        "method_evidence": authority_method_evidence,
        "ns_name_list": sorted(ns_name_list),
        "ns_glue_ip_list": sorted(ns_glue_ip_list),
        "unique_ip_set": sorted(unique_ip_set),
        "soa_mname": soa_mname,
        "soa_serial": soa_serial,
        "random_label": random_label_value,
        "wildcard_hit": wildcard_hit,
        "axfr_success": axfr_success,
        "axfr_record_count": axfr_record_count,
        "axfr_zone_hash": axfr_zone_hash,
        "step_outcomes": step_outcomes,
        "records": records,
    }
    return {
        "success": success,
        "status": "success" if success else "failed",
        "resolved_target": ",".join(primary["resolved_ips"]) if primary["resolved_ips"] else host_target,
        "latency_ms": primary["latency_ms"],
        "error_code": "" if success else "dns_failed",
        "error_message": "" if success else (primary.get("error_message") or "DNS 无有效答案"),
        "raw_payload": raw_payload,
        "detail": {
            "resolver_ip": resolver_ip,
            "record_type": cleaned["record_type"],
            "rcode": primary["rcode"],
            "query_ms": primary["latency_ms"],
            "answers_text": json.dumps(primary["answer"], ensure_ascii=False),
            "authority_text": json.dumps(primary["authority"], ensure_ascii=False),
            "additional_text": json.dumps(primary["additional"], ensure_ascii=False),
            "resolved_ips_text": json.dumps(primary["resolved_ips"], ensure_ascii=False),
            "cname_chain_text": json.dumps(primary["cname_chain"], ensure_ascii=False),
            "observation_payload": observation_payload,
        },
    }


def execute_mtr_probe(target, options, region=None, node=None):
    host_target = resolve_probe_host(target)
    max_hops = int(options.get("max_hops", 10))
    query_count = int(options.get("query_count", 1))
    timeout = float(options.get("timeout", 1))
    numeric = bool(options.get("numeric", True))
    complete_on_unreached = bool(options.get("complete_on_unreached", False))
    system = platform.system().lower()

    if system == "windows":
        effective_probe_count = max(query_count, 3)
        command = ["tracert"]
        if numeric:
            command.append("-d")
        command += [
            "-h", str(max_hops),
            "-w", str(max(int(timeout * 1000), 200)),
            host_target,
        ]
        timeout_seconds = max(15, int(max_hops * effective_probe_count * max(timeout, 0.2)) + 10)
    else:
        effective_probe_count = query_count
        command = ["mtr", "--report", "--json", "-c", str(query_count), "-m", str(max_hops)]
        if numeric:
            command.append("-n")
        command.append(host_target)
        timeout_seconds = max(20, int(query_count * max(timeout, 1)) + 15)

    raw_payload = {
        "command": command,
        "target": host_target,
        "region": getattr(region, "code", ""),
        "node": getattr(node, "code", ""),
    }
    started = time.time()
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=timeout_seconds)
        raw_output = (result.stdout or "") + ("\n" + result.stderr if result.stderr else "")
        if system == "windows":
            parsed = parse_windows_mtr_compat_output(raw_output, host_target, max_hops, effective_probe_count)
        else:
            parsed = parse_mtr_output(raw_output, host_target, max_hops, query_count, system)
        latency_ms = parsed["avg_latency_ms"] if parsed["avg_latency_ms"] is not None else round((time.time() - started) * 1000, 2)
        destination_reached = parsed["destination_reached"]
        success = destination_reached or complete_on_unreached
        raw_payload.update(
            {
                "stdout": result.stdout,
                "stderr": result.stderr,
                "engine": "tracert_compat" if system == "windows" else "mtr",
            }
        )
        if destination_reached:
            error_message = ""
        elif complete_on_unreached and parsed["last_address"]:
            error_message = "未在 %s 跳内到达目标，最后响应节点 %s，已返回部分路径结果" % (
                max_hops,
                parsed["last_address"],
            )
        elif complete_on_unreached:
            error_message = "未在 %s 跳内到达目标，已返回部分路径结果" % max_hops
        elif parsed["last_address"]:
            error_message = "未在 %s 跳内到达目标，最后响应节点 %s" % (max_hops, parsed["last_address"])
        else:
            error_message = "未在 %s 跳内到达目标" % max_hops
        return {
            "success": success,
            "status": "success" if success else "failed",
            "resolved_target": parsed["resolved_ip"] or parsed["last_address"] or host_target,
            "latency_ms": latency_ms,
            "error_code": "" if success else "mtr_incomplete",
            "error_message": error_message,
            "raw_payload": raw_payload,
            "detail": {
                "max_hops": max_hops,
                "probe_count": effective_probe_count,
                "hop_count": parsed["hop_count"],
                "destination_reached": destination_reached,
                "packet_loss_pct": parsed["packet_loss_pct"],
                "best_latency_ms": parsed["best_latency_ms"],
                "avg_latency_ms": parsed["avg_latency_ms"],
                "worst_latency_ms": parsed["worst_latency_ms"],
                "jitter_ms": parsed["jitter_ms"],
                "hops_text": json.dumps(parsed["hops"], ensure_ascii=False),
                "raw_output_text": raw_output,
            },
        }
    except subprocess.TimeoutExpired as exc:
        return build_failed_result("mtr_timeout", str(exc), raw_payload)
    except FileNotFoundError:
        return build_failed_result("mtr_missing", "当前环境缺少 mtr/pathping 命令", raw_payload)
    except Exception as exc:
        return build_failed_result("mtr_error", str(exc), raw_payload)


def execute_traceroute_probe(target, options, region=None, node=None):
    host_target = resolve_probe_host(target)
    max_hops = int(options.get("max_hops", 12))
    query_count = int(options.get("query_count", 3))
    timeout = float(options.get("timeout", 1))
    numeric = bool(options.get("numeric", True))
    complete_on_unreached = bool(options.get("complete_on_unreached", False))
    system = platform.system().lower()

    if system == "windows":
        command = ["tracert"]
        if numeric:
            command.append("-d")
        command += ["-h", str(max_hops), "-w", str(max(int(timeout * 1000), 200)), host_target]
        timeout_seconds = max(15, int(max_hops * max(timeout, 0.2) * 3) + 10)
    else:
        command = ["traceroute", "-m", str(max_hops), "-w", str(timeout), "-q", str(query_count)]
        if numeric:
            command.append("-n")
        command.append(host_target)
        timeout_seconds = max(15, int(max_hops * query_count * max(timeout, 0.2)) + 10)

    raw_payload = {
        "command": command,
        "target": host_target,
        "region": getattr(region, "code", ""),
        "node": getattr(node, "code", ""),
    }
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=timeout_seconds)
        raw_output = (result.stdout or "") + ("\n" + result.stderr if result.stderr else "")
        parsed = parse_traceroute_output(raw_output, host_target, max_hops, query_count, system)
        destination_reached = parsed["destination_reached"]
        success = destination_reached or complete_on_unreached
        raw_payload.update({"stdout": result.stdout, "stderr": result.stderr})
        if destination_reached:
            error_message = ""
        elif complete_on_unreached and parsed["last_address"]:
            error_message = "未在 %s 跳内到达目标，最后响应节点 %s，已返回部分路径结果" % (
                max_hops,
                parsed["last_address"],
            )
        elif complete_on_unreached:
            error_message = "未在 %s 跳内到达目标，已返回部分路径结果" % max_hops
        elif parsed["last_address"]:
            error_message = "未在 %s 跳内到达目标，最后响应节点 %s" % (max_hops, parsed["last_address"])
        else:
            error_message = "未在 %s 跳内到达目标" % max_hops
        return {
            "success": success,
            "status": "success" if success else "failed",
            "resolved_target": parsed["resolved_ip"] or parsed["last_address"] or host_target,
            "latency_ms": parsed["final_latency_ms"],
            "error_code": "" if success else "traceroute_incomplete",
            "error_message": error_message,
            "raw_payload": raw_payload,
            "detail": {
                "max_hops": max_hops,
                "query_count": query_count,
                "hop_count": parsed["hop_count"],
                "destination_reached": destination_reached,
                "resolved_ip": parsed["resolved_ip"],
                "hops_text": json.dumps(parsed["hops"], ensure_ascii=False),
                "raw_output_text": raw_output,
            },
        }
    except subprocess.TimeoutExpired as exc:
        return build_failed_result("traceroute_timeout", str(exc), raw_payload)
    except FileNotFoundError:
        return build_failed_result("traceroute_missing", "当前环境缺少 traceroute/tracert 命令", raw_payload)
    except Exception as exc:
        return build_failed_result("traceroute_error", str(exc), raw_payload)


def build_failed_result(error_code, error_message, raw_payload):
    return {
        "success": False,
        "status": "failed",
        "resolved_target": "",
        "latency_ms": None,
        "error_code": error_code,
        "error_message": error_message,
        "raw_payload": raw_payload,
        "detail": {},
    }


def build_failed_dns_result(rcode, error_message, raw_payload, resolver_ip, record_type):
    data = build_failed_result("dns_failed", error_message, raw_payload)
    data["detail"] = {
        "resolver_ip": resolver_ip,
        "record_type": record_type,
        "rcode": rcode,
        "query_ms": None,
        "answers_text": "[]",
        "authority_text": "[]",
        "additional_text": "[]",
        "resolved_ips_text": "[]",
        "cname_chain_text": "[]",
    }
    return data


def timezone_now():
    try:
        from django.utils import timezone

        return timezone.now()
    except Exception:
        return None


def normalize_dns_name(value):
    return str(value or "").strip().rstrip(".").lower()


def split_dns_server(value, default_port=53):
    server = str(value or "").strip()
    if not server:
        return "", default_port
    if server.startswith("[") and "]" in server:
        host, _, tail = server[1:].partition("]")
        if tail.startswith(":") and tail[1:].isdigit():
            return host, int(tail[1:])
        return host, default_port
    if server.count(":") == 1:
        host, port = server.rsplit(":", 1)
        if port.isdigit():
            return host, int(port)
    return server, default_port


def resolve_authoritative_server(query_name, resolver_ip, timeout):
    zone_domain = infer_zone_domain(query_name, fallback=query_name)
    resolver_host, resolver_port = split_dns_server(resolver_ip)
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = [resolver_host]
    resolver.port = resolver_port
    resolver.timeout = timeout
    resolver.lifetime = timeout
    ns_answer = _dnspython_resolve(resolver, zone_domain, "NS")
    ns_target = None
    for item in ns_answer:
        ns_target = item.to_text().rstrip(".")
        break
    if not ns_target:
        raise RuntimeError("unable to resolve authoritative NS for %s" % zone_domain)
    try:
        ns_ip_answer = _dnspython_resolve(resolver, ns_target, "A")
        for item in ns_ip_answer:
            return item.to_text()
    except Exception:
        ns_ip_answer = _dnspython_resolve(resolver, ns_target, "AAAA")
        for item in ns_ip_answer:
            return item.to_text()
    raise RuntimeError("unable to resolve authoritative server address")


def _dnssec_find_rrset_and_rrsig(response, qname, rrtype):
    target = None
    sigset = None
    expected_name = normalize_dns_name(
        qname.to_text() if hasattr(qname, "to_text") else str(qname or "")
    )
    for rrset in response.answer:
        if normalize_dns_name(rrset.name.to_text()) != expected_name:
            continue
        if rrset.rdtype == rrtype:
            target = rrset
        if rrset.rdtype == dns.rdatatype.RRSIG:
            for rdata in rrset:
                if getattr(rdata, "type_covered", None) == rrtype:
                    sigset = rrset
                    break
    return target, sigset


def _dnssec_direct_query(server, name, rrtype, timeout, transport):
    host, port = split_dns_server(server)
    query = dns.message.make_query(name, rrtype, use_edns=0, want_dnssec=True)
    if str(transport or "udp").lower() == "tcp":
        return dns.query.tcp(query, host, timeout=timeout, port=port)
    return dns.query.udp(query, host, timeout=timeout, port=port)


def _dnssec_ds_matches_key(zone_name, ds_rrset, dnskey_rrset):
    digest_names = {1: "SHA1", 2: "SHA256", 4: "SHA384"}
    for ds in ds_rrset:
        algorithm = getattr(ds, "algorithm", None)
        digest_type = int(getattr(ds, "digest_type", 0) or 0)
        digest_name = digest_names.get(digest_type)
        if not digest_name:
            continue
        for key in dnskey_rrset:
            if getattr(key, "algorithm", None) != algorithm:
                continue
            try:
                computed = dns.dnssec.make_ds(zone_name, key, digest_name)
            except Exception:
                continue
            if getattr(computed, "digest", None) == getattr(ds, "digest", None):
                return True
    return False


def _dnssec_validate_rrset(rrset, sig_rrset, keys):
    if rrset is None or sig_rrset is None:
        return False, "missing_rrsig"
    try:
        dns.dnssec.validate(rrset, sig_rrset, keys)
        return True, ""
    except Exception as exc:
        return False, "%s: %s" % (type(exc).__name__, str(exc)[:120])


def collect_dnssec_validation(zone_domain, resolver_ip="", timeout=3, transport="tcp", resolvers=None):
    """轻量 DNSSEC 链校验：DS 摘要匹配 DNSKEY + DNSKEY/区域 RRset 的 RRSIG 验证。

    只返回事实和原因，不直接抛异常；探测环境无加密库或网络失败时记录 error，不误判为被篡改。
    """
    result = {
        "zone": normalize_dns_name(zone_domain),
        "status": "error",
        "validated": False,
        "dsCount": 0,
        "dnskeyCount": 0,
        "resolver": "",
        "reasons": [],
        "scope": "ds_dnskey_rrsig_zone",
    }
    zone = result["zone"]
    if not zone:
        result["reasons"].append("missing_zone")
        return result
    candidates = []
    for item in [resolver_ip] + list(resolvers or []):
        value = str(item or "").strip()
        if value and value not in candidates:
            candidates.append(value)
    if not candidates:
        result["reasons"].append("no_resolver")
        return result
    try:
        zone_name = dns.name.from_text(zone)
        ds_rrset = None
        ds_query_ok = False
        query_errors = []
        for server in candidates:
            try:
                response = _dnssec_direct_query(server, zone_name, dns.rdatatype.DS, timeout, transport)
            except Exception as exc:
                query_errors.append("DS@%s:%s" % (server, type(exc).__name__))
                continue
            ds_query_ok = True
            ds_rrset, _ = _dnssec_find_rrset_and_rrsig(response, zone_name, dns.rdatatype.DS)
            if ds_rrset is not None:
                result["resolver"] = server
                break
        if ds_rrset is None:
            if ds_query_ok:
                result["status"] = "unsigned"
                result["validated"] = False
                return result
            result["reasons"] = query_errors[:4] or ["ds_query_failed"]
            return result
        result["dsCount"] = len(ds_rrset)
        dnskey_rrset = None
        dnskey_sig = None
        dnskey_query_errors = []
        for server in candidates:
            try:
                response = _dnssec_direct_query(server, zone_name, dns.rdatatype.DNSKEY, timeout, transport)
            except Exception as exc:
                dnskey_query_errors.append("DNSKEY@%s:%s" % (server, type(exc).__name__))
                continue
            key_candidate, sig_candidate = _dnssec_find_rrset_and_rrsig(response, zone_name, dns.rdatatype.DNSKEY)
            if key_candidate is not None and (sig_candidate is not None or dnskey_rrset is None):
                dnskey_rrset = key_candidate
                dnskey_sig = sig_candidate
                result["resolver"] = server
            if dnskey_rrset is not None and dnskey_sig is not None:
                break
        if dnskey_rrset is None:
            result["status"] = "invalid"
            result["reasons"] = ["missing_dnskey"] + dnskey_query_errors[:2]
            return result
        result["dnskeyCount"] = len(dnskey_rrset)
        supported_algorithms = {5, 7, 8, 10, 13, 14}
        algorithms = {
            int(getattr(key, "algorithm", 0) or 0)
            for key in dnskey_rrset
            if getattr(key, "algorithm", None) is not None
        }
        unsupported = sorted(algorithms - supported_algorithms)
        if unsupported:
            result["status"] = "incomplete"
            result["reasons"] = ["unsupported_algorithm_%s" % ",".join(str(item) for item in unsupported)]
            return result
        if not _dnssec_ds_matches_key(zone_name, ds_rrset, dnskey_rrset):
            result["status"] = "invalid"
            result["reasons"] = ["ds_dnskey_mismatch"]
            return result
        if dnskey_sig is None:
            result["status"] = "invalid"
            result["reasons"] = ["missing_rrsig_dnskey"]
            return result
        keys = {zone_name: dnskey_rrset}
        ok, reason = _dnssec_validate_rrset(dnskey_rrset, dnskey_sig, keys)
        if not ok:
            lowered = str(reason or "").lower()
            if "unknown algorithm" in lowered or "unsupported" in lowered or "requires python" in lowered:
                result["status"] = "incomplete"
                result["reasons"] = ["validation_unavailable", reason]
            else:
                result["status"] = "invalid"
                result["reasons"] = ["dnskey_rrsig_invalid", reason]
            return result
        zone_rrset_validated = False
        zone_reasons = []
        for rrtype, label in ((dns.rdatatype.SOA, "soa"), (dns.rdatatype.NS, "ns")):
            candidate_rrset = None
            candidate_sig = None
            for server in candidates:
                try:
                    response = _dnssec_direct_query(server, zone_name, rrtype, timeout, transport)
                except Exception as exc:
                    zone_reasons.append("%s@%s:%s" % (label, server, type(exc).__name__))
                    continue
                candidate_rrset, candidate_sig = _dnssec_find_rrset_and_rrsig(response, zone_name, rrtype)
                if candidate_rrset is not None and candidate_sig is not None:
                    result["resolver"] = server
                    break
            if candidate_rrset is None or candidate_sig is None:
                zone_reasons.append("missing_rrsig_%s" % label)
                continue
            ok, reason = _dnssec_validate_rrset(candidate_rrset, candidate_sig, keys)
            if ok:
                zone_rrset_validated = True
                break
            lowered = str(reason or "").lower()
            if "unknown algorithm" in lowered or "unsupported" in lowered or "requires python" in lowered:
                result["status"] = "incomplete"
                result["reasons"] = ["validation_unavailable", reason]
                return result
            zone_reasons.append("%s_rrsig_invalid:%s" % (label, reason))
        if not zone_rrset_validated:
            result["status"] = "invalid"
            result["reasons"] = ["zone_rrsig_validation_failed"] + zone_reasons[:4]
            return result
        result["status"] = "valid"
        result["validated"] = True
        return result
    except Exception as exc:
        result["status"] = "error"
        result["reasons"] = ["%s: %s" % (type(exc).__name__, str(exc)[:120])]
        return result


def response_flags_dict(response):
    flags = {
        "aa": bool(response.flags & dns.flags.AA),
        "ra": bool(response.flags & dns.flags.RA),
        "ad": bool(response.flags & dns.flags.AD),
        "cd": bool(response.flags & dns.flags.CD),
        "rd": bool(response.flags & dns.flags.RD),
        "edns": bool(response.edns >= 0),
    }
    return flags


def format_dns_response_output(response, answer_lines, authority_lines, additional_lines, latency_ms):
    rcode = dns.rcode.to_text(response.rcode())
    header = [";; ->>HEADER<<- status: %s" % rcode]
    if answer_lines:
        header.append(";; ANSWER SECTION:")
        header.extend(answer_lines)
        header.append("")
    if authority_lines:
        header.append(";; AUTHORITY SECTION:")
        header.extend(authority_lines)
        header.append("")
    if additional_lines:
        header.append(";; ADDITIONAL SECTION:")
        header.extend(additional_lines)
        header.append("")
    if latency_ms is not None:
        header.append(";; Query time: %s msec" % int(latency_ms))
    return "\n".join(header).strip()


def detect_dns_error_kind(error_message, rcode="DNSERROR"):
    message = str(error_message or "").lower()
    if "connection refused" in message or "actively refused" in message:
        return "connection_refused"
    if rcode == "SERVFAIL":
        return "servfail"
    if "timed out" in message or "timeout" in message:
        return "timeout"
    if rcode == "REFUSED":
        return "refused"
    return "dns_error"


def run_single_dns_query(query_name, record_type, resolver_ip, timeout, transport, server_mode, edns=True, dnssec=False, recursion_desired=True):
    if record_type == "AXFR":
        started = time.time()
        try:
            server = resolver_ip if server_mode == "resolver" else resolve_authoritative_server(query_name, resolver_ip, timeout)
            server, server_port = split_dns_server(server)
            transfer = dns.query.xfr(server, query_name, timeout=timeout, lifetime=timeout, port=server_port)
            zone = dns.zone.from_xfr(transfer, relativize=False)
            answer_lines = []
            for name, ttl, rdata in zone.iterate_rdatas():
                answer_lines.append("%s %s IN %s %s" % (name.to_text(), ttl, dns.rdatatype.to_text(rdata.rdtype), rdata.to_text()))
            latency_ms = round((time.time() - started) * 1000, 2)
            raw_output = "\n".join(answer_lines)
            return {
                "rcode": "NOERROR",
                "latency_ms": latency_ms,
                "answer": answer_lines,
                "authority": [],
                "additional": [],
                "resolved_ips": [item.split()[-1] for item in answer_lines if " IN A " in item or " IN AAAA " in item],
                "cname_chain": [],
                "error_kind": "",
                "error_message": "",
                "flags": {"aa": True, "ra": False, "ad": False, "cd": False, "rd": False, "edns": bool(edns)},
                "raw_output": raw_output,
                "success": True,
                "server_mode": server_mode,
            }
        except Exception as exc:
            return {
                "rcode": "AXFRERROR",
                "latency_ms": None,
                "answer": [],
                "authority": [],
                "additional": [],
                "resolved_ips": [],
                "cname_chain": [],
                "error_kind": detect_dns_error_kind(str(exc), "AXFRERROR"),
                "error_message": str(exc),
                "flags": {},
                "raw_output": str(exc),
                "success": False,
                "server_mode": server_mode,
            }

    query = dns.message.make_query(
        query_name,
        dns.rdatatype.from_text(record_type),
        use_edns=0 if (edns or dnssec) else None,
        want_dnssec=dnssec,
    )
    if not recursion_desired:
        query.flags &= ~dns.flags.RD
    started = time.time()
    try:
        server = resolver_ip if server_mode == "resolver" else resolve_authoritative_server(query_name, resolver_ip, timeout)
        server, server_port = split_dns_server(server)
        response = dns.query.tcp(query, server, timeout=timeout, port=server_port) if transport == "tcp" else dns.query.udp(query, server, timeout=timeout, port=server_port)
        latency_ms = round((time.time() - started) * 1000, 2)
        answer_lines = rrset_lines(response.answer)
        authority_lines = rrset_lines(response.authority)
        additional_lines = rrset_lines(response.additional)
        resolved_ips = [item.split()[-1] for item in answer_lines if is_ip(item.split()[-1])]
        cname_chain = [item.split()[-1].rstrip(".") for item in answer_lines if " CNAME " in item]
        rcode = dns.rcode.to_text(response.rcode())
        return {
            "rcode": rcode,
            "latency_ms": latency_ms,
            "answer": answer_lines,
            "authority": authority_lines,
            "additional": additional_lines,
            "resolved_ips": resolved_ips,
            "cname_chain": cname_chain,
            "error_kind": "" if rcode == "NOERROR" else detect_dns_error_kind("", rcode),
            "error_message": "" if rcode == "NOERROR" else rcode,
            "flags": response_flags_dict(response),
            "edns_options": _parse_edns_options(response),
            "raw_output": format_dns_response_output(response, answer_lines, authority_lines, additional_lines, latency_ms),
            "success": rcode == "NOERROR" and bool(answer_lines),
            "server_mode": server_mode,
        }
    except dns.exception.Timeout as exc:
        return {
            "rcode": "TIMEOUT",
            "latency_ms": None,
            "answer": [],
            "authority": [],
            "additional": [],
            "resolved_ips": [],
            "cname_chain": [],
            "error_kind": "timeout",
            "error_message": str(exc),
            "flags": {},
            "raw_output": str(exc),
            "success": False,
            "server_mode": server_mode,
        }
    except Exception as exc:
        return {
            "rcode": "DNSERROR",
            "latency_ms": None,
            "answer": [],
            "authority": [],
            "additional": [],
            "resolved_ips": [],
            "cname_chain": [],
            "error_kind": detect_dns_error_kind(str(exc), "DNSERROR"),
            "error_message": str(exc),
            "flags": {},
            "raw_output": str(exc),
            "success": False,
            "server_mode": server_mode,
        }


def rrset_lines(rrsets):
    rows = []
    for rrset in rrsets or []:
        rrtype = dns.rdatatype.to_text(rrset.rdtype)
        for rr in rrset:
            rows.append("%s %s IN %s %s" % (rrset.name.to_text(), rrset.ttl, rrtype, rr.to_text()))
    return rows


def resolve_probe_host(target):
    parsed = urlparse(target)
    return parsed.hostname or target


def resolve_target_ips(target):
    host_target = resolve_probe_host(target)
    if is_ip(host_target):
        return [host_target]
    ips = set()
    try:
        for item in socket.getaddrinfo(host_target, None):
            ip = item[4][0]
            if is_ip(ip):
                ips.add(ip)
    except socket.gaierror:
        return []
    return sorted(ips)


def parse_ping_output(raw_output):
    stats_match = PING_STATS_RE.search(raw_output)
    rtt_match = PING_RTT_RE.search(raw_output)
    if not stats_match:
        return None

    sent = int(stats_match.group("sent_en") or stats_match.group("sent_zh") or 0)
    received = int(stats_match.group("recv_en") or stats_match.group("recv_zh") or 0)
    loss_pct = float(stats_match.group("loss_en") or stats_match.group("loss_zh") or 100)
    min_ms = max_ms = avg_ms = None
    if rtt_match:
        min_ms = float(rtt_match.group("min_en") or rtt_match.group("min_zh") or 0)
        max_ms = float(rtt_match.group("max_en") or rtt_match.group("max_zh") or 0)
        avg_ms = float(rtt_match.group("avg_en") or rtt_match.group("avg_zh") or 0)

    return {
        "sent": sent,
        "received": received,
        "loss_pct": loss_pct,
        "min_ms": min_ms,
        "max_ms": max_ms,
        "avg_ms": avg_ms,
    }


def parse_mtr_output(raw_output, target, max_hops, query_count, system):
    target_ips = resolve_target_ips(target)
    if system == "windows":
        return parse_pathping_output(raw_output, target, target_ips, max_hops, query_count)
    return parse_linux_mtr_output(raw_output, target, target_ips, max_hops, query_count)


def parse_traceroute_output(raw_output, target, max_hops, query_count, system):
    target_ips = resolve_target_ips(target)
    if system == "windows":
        return parse_windows_traceroute_output(raw_output, target, target_ips, max_hops, query_count)
    return parse_linux_traceroute_output(raw_output, target, target_ips, max_hops, query_count)


def parse_linux_mtr_output(raw_output, target, target_ips, max_hops, query_count):
    try:
        payload = json.loads(raw_output)
    except ValueError:
        return parse_linux_mtr_report_text(raw_output, target, target_ips, max_hops, query_count)

    hubs = payload.get("report", {}).get("hubs", []) or []
    hops = []
    for hub in hubs:
        address = str(hub.get("host") or hub.get("Host") or hub.get("ip") or hub.get("IP") or "")
        avg_ms = safe_float(hub.get("Avg") or hub.get("avg"))
        best_ms = safe_float(hub.get("Best") or hub.get("best"))
        worst_ms = safe_float(hub.get("Wrst") or hub.get("worst"))
        last_ms = safe_float(hub.get("Last") or hub.get("last") or avg_ms)
        loss_pct = safe_float(hub.get("Loss%") or hub.get("loss")) or 0
        jitter_ms = safe_float(hub.get("StDev") or hub.get("stdev"))
        hops.append(
            {
                "hop": int(hub.get("count") or len(hops) + 1),
                "address": address,
                "host": address,
                "lossPct": loss_pct,
                "lastMs": last_ms,
                "avgMs": avg_ms,
                "bestMs": best_ms,
                "worstMs": worst_ms,
                "jitterMs": jitter_ms,
            }
        )
    return build_mtr_parse_result(hops, target, target_ips, max_hops, query_count)


def parse_linux_mtr_report_text(raw_output, target, target_ips, max_hops, query_count):
    hops = []
    for line in raw_output.splitlines():
        match = MTR_TEXT_HOP_RE.match(line.strip())
        if not match:
            continue
        hops.append(
            {
                "hop": int(match.group("hop")),
                "address": match.group("host"),
                "host": match.group("host"),
                "lossPct": safe_float(match.group("loss")) or 0,
                "lastMs": safe_float(match.group("last")),
                "avgMs": safe_float(match.group("avg")),
                "bestMs": safe_float(match.group("best")),
                "worstMs": safe_float(match.group("wrst")),
                "jitterMs": safe_float(match.group("stdev")),
            }
        )
    return build_mtr_parse_result(hops, target, target_ips, max_hops, query_count)


def parse_pathping_output(raw_output, target, target_ips, max_hops, query_count):
    hops_by_number = {}

    for line in raw_output.splitlines():
        match = re.match(r"^\s*(\d+)\s+(.*)$", line)
        if not match:
            continue
        hop_number = int(match.group(1))
        if hop_number == 0:
            continue
        remainder = match.group(2).strip()
        if not remainder:
            continue
        if PATHPING_LOSS_RE.search(remainder):
            continue
        if "Lost/Sent" in remainder or "已丢失/已发送" in remainder:
            continue
        address = extract_last_address(remainder)
        hops_by_number[hop_number] = {
            "hop": hop_number,
            "address": address,
            "host": address,
            "lossPct": None,
            "linkLossPct": None,
            "lastMs": None,
            "avgMs": None,
            "bestMs": None,
            "worstMs": None,
            "jitterMs": None,
        }

    for line in raw_output.splitlines():
        match = re.match(r"^\s*(\d+)\s+(.*)$", line)
        if not match:
            continue
        hop_number = int(match.group(1))
        if hop_number == 0:
            continue
        remainder = match.group(2).strip()
        if not remainder or remainder.endswith("|") or not PATHPING_LOSS_RE.search(remainder):
            continue
        hop = hops_by_number.setdefault(
            hop_number,
            {
                "hop": hop_number,
                "address": "",
                "host": "",
                "lossPct": None,
                "linkLossPct": None,
                "lastMs": None,
                "avgMs": None,
                "bestMs": None,
                "worstMs": None,
                "jitterMs": None,
            },
        )
        hop["address"] = hop["address"] or extract_last_address(remainder)
        hop["host"] = hop["address"]
        ms_match = MS_TOKEN_RE.search(remainder)
        if ms_match:
            rtt_ms = parse_ms_token(ms_match.group(0))
            hop["lastMs"] = rtt_ms
            hop["avgMs"] = rtt_ms
            hop["bestMs"] = rtt_ms
            hop["worstMs"] = rtt_ms
        loss_matches = PATHPING_LOSS_RE.findall(remainder)
        if loss_matches:
            hop["lossPct"] = float(loss_matches[0][2])
        if len(loss_matches) > 1:
            hop["linkLossPct"] = float(loss_matches[1][2])

    hops = [hops_by_number[number] for number in sorted(hops_by_number)]
    return build_mtr_parse_result(hops, target, target_ips, max_hops, query_count)


def build_mtr_parse_result(hops, target, target_ips, max_hops, query_count):
    normalized_hops = [normalize_hop_entry(item) for item in hops if item.get("hop")]
    reached_hop = next(
        (hop for hop in normalized_hops if matches_destination(hop.get("address"), target, target_ips)),
        None,
    )
    destination_reached = reached_hop is not None
    responsive_hops = [hop for hop in normalized_hops if hop.get("address")]
    last_responsive_hop = responsive_hops[-1] if responsive_hops else {}
    final_hop = reached_hop or last_responsive_hop or (normalized_hops[-1] if normalized_hops else {})
    return {
        "hop_count": len(normalized_hops),
        "destination_reached": destination_reached,
        "resolved_ip": reached_hop.get("address", "") if reached_hop else "",
        "last_address": last_responsive_hop.get("address", ""),
        "packet_loss_pct": final_hop.get("lossPct") if final_hop.get("lossPct") is not None else 0,
        "best_latency_ms": final_hop.get("bestMs"),
        "avg_latency_ms": final_hop.get("avgMs"),
        "worst_latency_ms": final_hop.get("worstMs"),
        "jitter_ms": final_hop.get("jitterMs"),
        "hops": normalized_hops[:max_hops],
    }


def parse_windows_traceroute_output(raw_output, target, target_ips, max_hops, query_count):
    hops = []
    for line in raw_output.splitlines():
        match = re.match(r"^\s*(\d+)\s+(.*)$", line)
        if not match:
            continue
        hop_number = int(match.group(1))
        remainder = match.group(2).strip()
        probe_matches = list(re.finditer(r"(?:<\d+|\d+)\s*ms|\*", remainder, re.IGNORECASE))
        if not probe_matches:
            continue
        probes = [parse_ms_token(item.group(0)) for item in probe_matches[:3]]
        address = extract_last_address(remainder[probe_matches[-1].end():].strip())
        hops.append(
            {
                "hop": hop_number,
                "address": address,
                "host": address,
                "probes": probes,
            }
        )
    return build_traceroute_parse_result(hops, target, target_ips, max_hops, query_count)


def parse_linux_traceroute_output(raw_output, target, target_ips, max_hops, query_count):
    hops = []
    for line in raw_output.splitlines():
        match = re.match(r"^\s*(\d+)\s+(.*)$", line)
        if not match:
            continue
        hop_number = int(match.group(1))
        remainder = match.group(2).strip()
        address = extract_last_address(remainder)
        probes = [safe_float(value) for value in re.findall(r"(\d+(?:\.\d+)?)\s*ms", remainder)]
        if not probes and "*" in remainder:
            probes = [None] * max(query_count, remainder.count("*"))
        hops.append(
            {
                "hop": hop_number,
                "address": address,
                "host": address,
                "probes": probes,
            }
        )
    return build_traceroute_parse_result(hops, target, target_ips, max_hops, query_count)


def build_traceroute_parse_result(hops, target, target_ips, max_hops, query_count):
    normalized_hops = []
    for hop in hops:
        probes = hop.get("probes") or []
        numeric_probes = [value for value in probes if value is not None]
        normalized_hops.append(
            {
                "hop": hop["hop"],
                "address": hop.get("address", ""),
                "host": hop.get("host", "") or hop.get("address", ""),
                "probes": probes,
                "avgMs": round(sum(numeric_probes) / len(numeric_probes), 2) if numeric_probes else None,
                "lastMs": numeric_probes[-1] if numeric_probes else None,
                "timeoutCount": len([value for value in probes if value is None]),
            }
        )
    reached_hop = next(
        (hop for hop in normalized_hops if matches_destination(hop.get("address"), target, target_ips)),
        None,
    )
    destination_reached = reached_hop is not None
    responsive_hops = [hop for hop in normalized_hops if hop.get("address")]
    last_responsive_hop = responsive_hops[-1] if responsive_hops else {}
    final_hop = reached_hop or last_responsive_hop or (normalized_hops[-1] if normalized_hops else {})
    return {
        "hop_count": len(normalized_hops),
        "destination_reached": destination_reached,
        "resolved_ip": reached_hop.get("address", "") if reached_hop else "",
        "last_address": last_responsive_hop.get("address", ""),
        "final_latency_ms": final_hop.get("avgMs"),
        "hops": normalized_hops[:max_hops],
    }


def parse_windows_mtr_compat_output(raw_output, target, max_hops, probe_count):
    target_ips = resolve_target_ips(target)
    trace_data = parse_windows_traceroute_output(raw_output, target, target_ips, max_hops, probe_count)
    hops = []
    for hop in trace_data["hops"]:
        probes = hop.get("probes") or []
        numeric_probes = [value for value in probes if value is not None]
        timeout_count = len([value for value in probes if value is None])
        loss_pct = round((timeout_count / max(len(probes), 1)) * 100, 2) if probes else 100.0
        jitter_ms = round(statistics.pstdev(numeric_probes), 2) if len(numeric_probes) > 1 else 0.0
        hops.append(
            {
                "hop": hop["hop"],
                "address": hop.get("address", ""),
                "host": hop.get("host", "") or hop.get("address", ""),
                "lossPct": loss_pct,
                "linkLossPct": None,
                "lastMs": numeric_probes[-1] if numeric_probes else None,
                "avgMs": round(sum(numeric_probes) / len(numeric_probes), 2) if numeric_probes else None,
                "bestMs": min(numeric_probes) if numeric_probes else None,
                "worstMs": max(numeric_probes) if numeric_probes else None,
                "jitterMs": jitter_ms,
            }
        )
    return build_mtr_parse_result(hops, target, target_ips, max_hops, probe_count)


def normalize_hop_entry(hop):
    return {
        "hop": int(hop.get("hop") or 0),
        "address": hop.get("address", ""),
        "host": hop.get("host", "") or hop.get("address", ""),
        "lossPct": hop.get("lossPct"),
        "linkLossPct": hop.get("linkLossPct"),
        "lastMs": hop.get("lastMs"),
        "avgMs": hop.get("avgMs"),
        "bestMs": hop.get("bestMs"),
        "worstMs": hop.get("worstMs"),
        "jitterMs": hop.get("jitterMs"),
    }


def parse_ms_token(token):
    match = MS_TOKEN_RE.search(token or "")
    if not match:
        return None
    value = match.group("value")
    if value.startswith("<"):
        value = value[1:]
    return float(value)


def extract_last_address(text):
    if not text:
        return ""
    if "request timed out" in text.lower() or "请求超时" in text:
        return ""
    ip_matches = IPV4_RE.findall(text)
    if ip_matches:
        return ip_matches[-1]
    tail = text.strip().split()
    if not tail:
        return ""
    last_token = tail[-1].strip("[]()")
    if "*" in last_token or "timed" in text.lower():
        return ""
    return last_token


def matches_destination(address, target, target_ips):
    if not address:
        return False
    target_host = resolve_probe_host(target).rstrip(".").lower()
    if address.rstrip(".").lower() == target_host:
        return True
    return address in target_ips


def safe_float(value):
    if value in (None, ""):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def is_ip(value):
    try:
        socket.inet_pton(socket.AF_INET, value)
        return True
    except OSError:
        try:
            socket.inet_pton(socket.AF_INET6, value)
            return True
        except OSError:
            return False
