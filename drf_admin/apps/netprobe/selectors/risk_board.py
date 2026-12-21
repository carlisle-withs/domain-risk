from __future__ import annotations

import ipaddress
import os
import socket
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from django.utils.dateparse import parse_datetime
from functools import lru_cache
from urllib.parse import urlparse

from django.core.cache import cache
from django.utils import timezone

from dnsrisk.models import DnsBatchScanJob, DnsBatchScanResult, DnsObservationSnapshot
from dnsrisk.services import STABLE_BATCH_RISKS, get_method_code_by_risk, get_method_label_by_code
from netprobe.models import NetProbeBatchExecution, NetProbeBatchResult, NetProbeExecution, NetProbeExecutionRegion, NetProbeNode, NetProbeRegion
from netprobe.selectors.reporting import build_meta_payload


def _parse_detected_at(value):
    """解析事件时间：兼容带 Z 后缀 / 偏移 / naive 字符串，返回 aware datetime 或 None。"""
    if not value:
        return None
    if isinstance(value, datetime):
        parsed = value
    else:
        raw = str(value).strip()
        if not raw:
            return None
        parsed = parse_datetime(raw)
        if parsed is None:
            try:
                parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            except ValueError:
                return None
    if timezone.is_naive(parsed):
        parsed = timezone.make_aware(parsed, timezone.get_current_timezone())
    return parsed


WINDOW_HOURS = {"1h": 1, "24h": 24, "7d": 24 * 7, "30d": 24 * 30, "90d": 24 * 90}
SUPPORTED_PROTOCOLS = {"all", "dns", "http", "ping", "mtr", "traceroute"}
DNS_CONFIDENCE_LABELS = {
    "high_confidence": "高置信异常",
    "review_required": "需复核异常",
}
RISK_BOARD_OVERVIEW_CACHE_TTL = 30
HTTP_LATENCY_THRESHOLD = 1500
PING_LATENCY_THRESHOLD = 300
PING_LOSS_THRESHOLD = 20
MTR_LATENCY_THRESHOLD = 500
MTR_LOSS_THRESHOLD = 20
TRACEROUTE_LATENCY_THRESHOLD = 800
TRACEROUTE_HOP_THRESHOLD = 20
DNS_SUPPORTED_RISKS = set(STABLE_BATCH_RISKS)
DNS_RISK_ORDER = list(STABLE_BATCH_RISKS)
DNS_RISK_META = {
    "unreach": {
        "label": "DNS 服务不可达",
        "description": "解析请求超时或链路不可达，目标 DNS 服务当前不可访问。",
        "recommendation": "检查权威服务健康、网络连通性和防火墙策略，恢复可达后重扫确认。",
        "severity": "high",
        "confidenceTier": "high_confidence",
    },
    "no_service": {
        "label": "DNS 服务异常",
        "description": "DNS 返回 SERVFAIL，通常表示上游权威异常或解析服务状态不稳定。",
        "recommendation": "排查权威解析日志、上游转发配置和服务进程状态，修复后复测。",
        "severity": "high",
        "confidenceTier": "high_confidence",
    },
    "tld_deleted": {
        "label": "顶级域被删除",
        "description": "根区中该顶级域的委派数据被删除或缺失，顶级域下的服务无法被全球发现和访问。",
        "recommendation": "核查根区 TLD 委派记录和根服务器返回，确认是否发生单边撤销或异常删除，必要时联系注册局/根区运营方。",
        "severity": "high",
        "confidenceTier": "high_confidence",
    },
    "tld_tampered": {
        "label": "顶级域被篡改",
        "description": "根区中该顶级域的委派 NS/Glue 与可信根区基线不一致，存在被篡改风险。",
        "recommendation": "核查根区 TLD 委派 NS/Glue 和多根服务器一致性，确认是否被异常改写并及时处置。",
        "severity": "high",
        "confidenceTier": "high_confidence",
    },
    "refused": {
        "label": "DNS 查询被拒绝",
        "description": "目标服务拒绝响应查询，可能是 ACL 策略或权威配置异常。",
        "recommendation": "核对 ACL 和授权策略，确认合法查询来源可被正常处理。",
        "severity": "high",
        "confidenceTier": "high_confidence",
    },
    "empty_answer": {
        "label": "DNS 空应答",
        "description": "返回 NOERROR 但 ANSWER 为空，记录可见性与基线不一致。",
        "recommendation": "核查目标记录发布状态和权威区配置，确认是否发生误删或发布漂移。",
        "severity": "medium",
        "confidenceTier": "review_required",
    },
    "record_deletion": {
        "label": "记录整体缺失",
        "description": "主机名返回 NXDOMAIN，且基线中要求存在的主记录指纹非空。",
        "recommendation": "确认是否发生整体记录误删或域名下线，对照变更记录回滚后复测。",
        "severity": "medium",
        "confidenceTier": "review_required",
    },
    "missing_record": {
        "label": "主记录类型缺失",
        "description": "基线 required 的主记录类型在当前应答中完全缺失（例如 A 仍在但 MX 消失）。",
        "recommendation": "核查权威区配置和发布变更，补齐缺失记录类型后复核。",
        "severity": "medium",
        "confidenceTier": "review_required",
    },
    "record_value_drift": {
        "label": "主记录值变化",
        "description": "主记录类型仍存在，但记录值相对已批准基线发生变化（如 A/AAAA/CNAME/MX 等）。",
        "recommendation": "核对是否为正常业务变更或 CDN 轮换；如非预期，检查权威配置是否被篡改。",
        "severity": "medium",
        "confidenceTier": "review_required",
    },
    "resolution_path_anomaly": {
        "label": "解析路径异常",
        "description": "Root/TLD/Auth 逐跳解析路径失败，或终端 NS/Glue/Auth IP 与可信基线完全失配。",
        "recommendation": "核查注册局委派、TLD Glue 和权威 NS 地址，确认解析链未被异常改写。",
        "severity": "high",
        "confidenceTier": "review_required",
    },
    "latency_distribution_anomaly": {
        "label": "延迟分布异常",
        "description": "终端权威 NS/Auth IP 的查询延迟分布相对历史正常基线显著恶化。",
        "recommendation": "核查权威服务负载和网络链路质量，结合复测确认是否持续异常。",
        "severity": "medium",
        "confidenceTier": "review_required",
    },
    "route_path_anomaly": {
        "label": "路由路径异常",
        "description": "到终端权威 NS/Auth IP 的路由可达性、跳数或路径指纹相对历史正常基线异常变化。",
        "recommendation": "排查权威服务网络路由、防火墙、运营商路径和 Anycast 调度变化。",
        "severity": "medium",
        "confidenceTier": "review_required",
    },
    "ns_ip_hijack": {
        "label": "NS Glue IP 异常",
        "description": "NS 对应 Glue IP 与可信基线不一致，存在解析链路被劫持风险。",
        "recommendation": "核对注册局委派和 Glue 配置，确认 NS 地址归属与发布链路完整。",
        "severity": "medium",
        "confidenceTier": "review_required",
    },
    "domain_answer_hijack": {
        "label": "重要域名应答内容被篡改",
        "description": "权威链路实际应答记录或域名注册信息与可信基线不一致，疑似被篡改为其他站点。",
        "recommendation": "核查权威 DNS 应答记录、注册商/域名状态/注册 NS 与变更记录，确认是否被劫持。",
        "severity": "medium",
        "confidenceTier": "review_required",
    },
    "ns_name_hijack": {
        "label": "NS 名称异常",
        "description": "NS 主机名与可信基线不一致，权威链存在漂移或替换。",
        "recommendation": "核查域名委派与权威 NS 名称配置，恢复到可信基线并持续监控。",
        "severity": "medium",
        "confidenceTier": "review_required",
    },
    "resolver_divergence": {
        "label": "跨解析器结果差异",
        "description": "多解析器返回结果不收敛，可能存在区域污染、缓存漂移或运营分叉。",
        "recommendation": "对比多地解析链路和权威应答，排查缓存、污染和转发策略异常。",
        "severity": "medium",
        "confidenceTier": "review_required",
    },
}


def _safe_float(value, default=0.0):
    try:
        if value is None:
            return default
        return float(value)
    except (TypeError, ValueError):
        return default


def _normalize_window(window_code):
    return window_code if window_code in WINDOW_HOURS else "24h"


def _normalize_protocol(protocol_code):
    return protocol_code if protocol_code in SUPPORTED_PROTOCOLS else "all"


def _is_public_ip(value):
    try:
        ip_obj = ipaddress.ip_address(str(value or "").strip())
    except ValueError:
        return False
    return ip_obj.is_global


def _extract_public_ip(value, resolve_hostname=True):
    text = str(value or "").strip()
    if not text:
        return ""
    if _is_public_ip(text):
        return text
    parsed = urlparse(text if "://" in text else "//%s" % text)
    host = parsed.hostname or ""
    if _is_public_ip(host):
        return host
    if host and resolve_hostname:
        return _resolve_hostname_public_ip(host)
    return ""


def _parse_target_host(value):
    text = str(value or "").strip()
    if not text:
        return ""
    parsed = urlparse(text if "://" in text else "//%s" % text)
    if parsed.hostname:
        return parsed.hostname
    if "/" in text:
        return ""
    return text


def _resolve_hostname_public_ip(hostname):
    cache_key = "riskboard:resolve:%s" % hostname.lower()
    cached = cache.get(cache_key)
    if cached is not None:
        return cached
    resolved = ""
    try:
        for item in socket.getaddrinfo(hostname, None):
            ip_value = item[4][0]
            if _is_public_ip(ip_value):
                resolved = ip_value
                break
    except socket.gaierror:
        resolved = ""
    cache.set(cache_key, resolved, 60 * 60 * 24)
    return resolved


@lru_cache(maxsize=1)
def _get_geo_database():
    import IP2Location

    base_dir = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
    db_path = os.path.join(base_dir, "domaininfo", "views", "IP2LOCATION-LITE-DB5.IPV6.BIN")
    return IP2Location.IP2Location(db_path)


def _lookup_ip_geo(ip_value):
    if not _is_public_ip(ip_value):
        return None
    cache_key = "riskboard:geo:%s" % ip_value
    cached = cache.get(cache_key)
    if cached is not None:
        return cached
    try:
        response = _get_geo_database().get_all(ip_value)
    except Exception:
        payload = None
    else:
        payload = {
            "ip": ip_value,
            "country": response.country_long or "",
            "region": response.region or "",
            "city": response.city or "",
            "latitude": _safe_float(response.latitude, None),
            "longitude": _safe_float(response.longitude, None),
        }
        if payload["latitude"] is None or payload["longitude"] is None:
            payload = None
    cache.set(cache_key, payload, 60 * 60 * 24)
    return payload


def _geo_label(geo):
    if not geo:
        return ""
    return " / ".join([item for item in [geo.get("country"), geo.get("region"), geo.get("city")] if item])


def _region_map():
    regions = NetProbeRegion.objects.filter(is_active=True).order_by("display_order", "id")
    return {item.code: item for item in regions}


def _node_map():
    nodes = NetProbeNode.objects.select_related("region").all()
    return {item.code: item for item in nodes}


def _build_source(region_code, node_code, regions, nodes):
    region = regions.get(region_code) or regions.get("global")
    node = nodes.get(node_code) if node_code else None
    return {
        "regionCode": region.code if region else "global",
        "regionName": region.name if region else "全局",
        "lng": region.map_lng if region else 105.0,
        "lat": region.map_lat if region else 35.0,
        "nodeCode": node.code if node else "",
        "nodeName": node.name if node else "",
    }


def _build_target(target_label, target_ip, resolve_hostname=True):
    ip_value = _extract_public_ip(target_ip, resolve_hostname=False) or _extract_public_ip(
        target_label,
        resolve_hostname=resolve_hostname,
    )
    geo = _lookup_ip_geo(ip_value) if ip_value else None
    return {
        "label": target_label or ip_value or "未知目标",
        "ip": ip_value,
        "geoLabel": _geo_label(geo),
        "lng": geo.get("longitude") if geo else None,
        "lat": geo.get("latitude") if geo else None,
    }


def _timeline_key(dt, window_code):
    if not dt:
        return ""
    if window_code in {"7d", "30d", "90d"}:
        return dt.strftime("%m-%d")
    return dt.strftime("%m-%d %H:00")


def _build_distribution(counter):
    return [{"name": key, "value": value} for key, value in counter.items()]


def _risk_type_sort_key(risk_type):
    try:
        return DNS_RISK_ORDER.index(risk_type)
    except ValueError:
        return len(DNS_RISK_ORDER)


def _build_risk_type_payload(events):
    dns_events = [event for event in events if event.get("protocol") == "dns" and event.get("riskType") in DNS_SUPPORTED_RISKS]
    total_count = len(dns_events)
    grouped = defaultdict(list)
    for event in dns_events:
        grouped[event["riskType"]].append(event)

    categories = []
    for risk_type in sorted(grouped.keys(), key=_risk_type_sort_key):
        rows = sorted(grouped[risk_type], key=lambda item: item.get("detectedAt") or "", reverse=True)
        meta = DNS_RISK_META.get(risk_type, {})
        region_counter = Counter(item.get("sourceRegionName") or "未知地区" for item in rows)
        target_counter = Counter(item.get("targetLabel") or item.get("domainLabel") or item.get("targetIp") or "未知目标" for item in rows)
        confidence_tier = rows[0].get("confidenceTier") or meta.get("confidenceTier") or ""
        confidence_label = rows[0].get("confidenceLabel") or DNS_CONFIDENCE_LABELS.get(confidence_tier, "")
        severity = rows[0].get("severity") or meta.get("severity") or "medium"
        count = len(rows)
        categories.append(
            {
                "riskType": risk_type,
                "label": meta.get("label") or risk_type,
                "description": meta.get("description") or "",
                "recommendation": meta.get("recommendation") or "",
                "severity": severity,
                "confidenceTier": confidence_tier,
                "confidenceLabel": confidence_label,
                "count": count,
                "percentage": round((count / total_count) * 100, 2) if total_count else 0,
                "latestDetectedAt": rows[0].get("detectedAt") if rows else "",
                "sourceRegionCount": len(region_counter),
                "targetCount": len(target_counter),
                "topRegions": [{"name": key, "value": value} for key, value in region_counter.most_common(5)],
                "topTargets": [{"name": key, "value": value} for key, value in target_counter.most_common(5)],
                "samples": [
                    {
                        "eventId": item["eventId"],
                        "title": item["title"],
                        "summary": item["summary"],
                        "targetLabel": item["targetLabel"],
                        "domainLabel": item["domainLabel"],
                        "targetIp": item["targetIp"],
                        "targetGeoLabel": item["targetGeoLabel"],
                        "sourceRegionName": item["sourceRegionName"],
                        "nodeName": item.get("nodeName") or "",
                        "resultCode": item["resultCode"],
                        "detectedAt": item["detectedAt"],
                        "drilldownUrl": item["drilldownUrl"],
                    }
                    for item in rows[:8]
                ],
            }
        )

    high_confidence_count = sum(item["count"] for item in categories if item["confidenceTier"] == "high_confidence")
    review_required_count = sum(item["count"] for item in categories if item["confidenceTier"] == "review_required")
    return {
        "summary": {
            "categoryCount": len(categories),
            "eventCount": total_count,
            "highConfidenceCount": high_confidence_count,
            "reviewRequiredCount": review_required_count,
        },
        "categories": categories,
    }


def _build_overview_cache_key(window_code, protocol_code, environment):
    return "riskboard:overview:%s:%s:%s" % (window_code, protocol_code, environment)


def _build_node_distribution_cache_key(window_code, protocol_code, environment):
    return "riskboard:node-distribution:%s:%s:%s" % (window_code, protocol_code, environment)


def _build_batch_risk_overview_cache_key(window_code, protocol_code, environment):
    return "riskboard:batch-risk:%s:%s:%s" % (window_code, protocol_code, environment)


def _build_globe_layers_cache_key(window_code, environment):
    return "riskboard:globe-layers:%s:%s" % (window_code, environment)


def _build_dns_events(since, environment, protocol_code, regions, nodes):
    if protocol_code not in {"all", "dns"}:
        return []
    result_ids = list(
        DnsBatchScanResult.objects.filter(job__environment=environment, status="suspicious", create_time__gte=since)
        .order_by("-create_time")
        .values_list("id", flat=True)[:200]
    )
    if not result_ids:
        return []
    queryset = (
        DnsBatchScanResult.objects.select_related("job", "domain", "host", "snapshot")
        .filter(id__in=result_ids)
        .defer(
            "job__filters_text",
            "job__summary_text",
            "domain__notes",
            "host__notes",
            "snapshot__query_plan_text",
            "snapshot__raw_output_text",
            "snapshot__flags_text",
            "snapshot__summary_message",
        )
        .order_by("-create_time")[:200]
    )
    events = []
    for result in queryset:
        evidence = result.evidence or {}
        verdicts = evidence.get("verdicts") or []
        snapshot = result.snapshot
        if not snapshot and evidence.get("snapshotId"):
            snapshot = DnsObservationSnapshot.objects.filter(id=evidence.get("snapshotId")).first()
        risk_rows = []
        for verdict in verdicts:
            risk_type = verdict.get("riskType") or ""
            verdict_status = verdict.get("status")
            if verdict_status not in (None, "", "suspicious"):
                continue
            if risk_type in DNS_SUPPORTED_RISKS:
                risk_rows.append(verdict)
        if not risk_rows:
            for risk_type in result.risk_types:
                if risk_type not in DNS_SUPPORTED_RISKS:
                    continue
                risk_rows.append(
                    {
                        "riskType": risk_type,
                        "severity": DNS_RISK_META.get(risk_type, {}).get("severity") or ("high" if risk_type in {"unreach", "no_service", "refused"} else "medium"),
                        "confidenceTier": "high_confidence" if risk_type in {"unreach", "no_service", "refused"} else "review_required",
                        "confidenceLabel": DNS_CONFIDENCE_LABELS.get(
                            "high_confidence" if risk_type in {"unreach", "no_service", "refused"} else "review_required"
                        ),
                        "summary": result.summary_message,
                        "methodCode": get_method_code_by_risk(risk_type),
                        "methodLabel": get_method_label_by_code(get_method_code_by_risk(risk_type)),
                    }
                )
        source = _build_source(snapshot.region_code if snapshot else "global", snapshot.node_code if snapshot else "", regions, nodes)
        target_ip = ""
        if snapshot and snapshot.unique_ip_set:
            target_ip = snapshot.unique_ip_set[0]
        elif snapshot and snapshot.ns_glue_ip_list:
            target_ip = snapshot.ns_glue_ip_list[0]
        target = _build_target(result.host.fqdn if result.host else (snapshot.fqdn if snapshot else ""), target_ip, resolve_hostname=False)
        domain_label = result.domain.domain if result.domain else (snapshot.zone_domain if snapshot else "")
        for verdict in risk_rows:
            detected_at = verdict.get("detectedAt") or (result.create_time.isoformat() if result.create_time else "")
            events.append(
                {
                    "eventId": "dns-%s-%s" % (result.id, verdict.get("riskType")),
                    "kind": "dns_risk",
                    "protocol": "dns",
                    "severity": verdict.get("severity") or result.severity or "medium",
                    "confidenceTier": verdict.get("confidenceTier") or evidence.get("confidenceTier") or "",
                    "confidenceLabel": verdict.get("confidenceLabel")
                    or DNS_CONFIDENCE_LABELS.get(verdict.get("confidenceTier") or evidence.get("confidenceTier"), ""),
                    "title": "%s: %s" % (result.host.fqdn if result.host else snapshot.fqdn if snapshot else "DNS 风险", verdict.get("riskType")),
                    "summary": verdict.get("summary") or result.summary_message,
                    "riskType": verdict.get("riskType"),
                    "methodCode": verdict.get("methodCode") or get_method_code_by_risk(verdict.get("riskType")),
                    "methodLabel": verdict.get("methodLabel") or get_method_label_by_code(get_method_code_by_risk(verdict.get("riskType"))),
                    "targetLabel": result.host.fqdn if result.host else (snapshot.fqdn if snapshot else ""),
                    "domainLabel": domain_label,
                    "targetIp": target["ip"],
                    "targetGeoLabel": target["geoLabel"],
                    "targetLng": target["lng"],
                    "targetLat": target["lat"],
                    "sourceRegionCode": source["regionCode"],
                    "sourceRegionName": source["regionName"],
                    "sourceLng": source["lng"],
                    "sourceLat": source["lat"],
                    "nodeCode": source["nodeCode"],
                    "nodeName": source["nodeName"],
                    "resultCode": result.rcode or result.error_kind,
                    "detectedAt": detected_at,
                    "drilldownUrl": "/network-probe/dns-trust/scans?jobId=%s&keyword=%s"
                    % (result.job_id, result.host.fqdn if result.host else domain_label),
                }
            )
    return events


def _classify_http(row, detail):
    http_status = int(detail.get("httpStatus") or detail.get("http_status") or 0)
    total_ms = _safe_float(detail.get("totalMs") or detail.get("total_ms") or row.latency_ms)
    if not row.success or row.status == "failed" or row.error_code:
        return "high", "HTTP 失败或超时"
    if http_status >= 500:
        return "high", "HTTP 5xx 异常"
    if total_ms >= HTTP_LATENCY_THRESHOLD:
        return "medium", "HTTP 延迟偏高"
    return "", ""


def _classify_ping(row, detail):
    loss_pct = _safe_float(detail.get("loss_pct") or detail.get("lossPct"))
    avg_ms = _safe_float(detail.get("avg_ms") or detail.get("avgMs") or row.latency_ms)
    if not row.success or row.status == "failed" or row.error_code:
        return "high", "PING 失败或超时"
    if loss_pct >= PING_LOSS_THRESHOLD:
        return "medium", "PING 丢包偏高"
    if avg_ms >= PING_LATENCY_THRESHOLD:
        return "medium", "PING 延迟偏高"
    return "", ""


def _classify_mtr(row, detail):
    reached = detail.get("destination_reached")
    loss_pct = _safe_float(detail.get("packet_loss_pct"))
    avg_ms = _safe_float(detail.get("avg_latency_ms") or row.latency_ms)
    if not row.success or row.status == "failed" or row.error_code or reached is False:
        return "high", "MTR 未达目标"
    if loss_pct >= MTR_LOSS_THRESHOLD:
        return "medium", "MTR 丢包偏高"
    if avg_ms >= MTR_LATENCY_THRESHOLD:
        return "medium", "MTR 延迟偏高"
    return "", ""


def _classify_traceroute(row, detail):
    reached = detail.get("destination_reached")
    hop_count = int(detail.get("hop_count") or 0)
    avg_ms = _safe_float(row.latency_ms)
    if not row.success or row.status == "failed" or row.error_code or reached is False:
        return "high", "Traceroute 未达目标"
    if hop_count >= TRACEROUTE_HOP_THRESHOLD:
        return "medium", "Traceroute 跳数偏高"
    if avg_ms >= TRACEROUTE_LATENCY_THRESHOLD:
        return "medium", "Traceroute 延迟偏高"
    return "", ""


def _protocol_anomaly(protocol, row, detail):
    if protocol == "http":
        return _classify_http(row, detail)
    if protocol == "ping":
        return _classify_ping(row, detail)
    if protocol == "mtr":
        return _classify_mtr(row, detail)
    if protocol == "traceroute":
        return _classify_traceroute(row, detail)
    return "", ""


def _build_protocol_event(protocol, row, detail, source, drilldown_url, target_label, result_code):
    severity, summary = _protocol_anomaly(protocol, row, detail)
    if not severity:
        return None
    target_ip = _extract_public_ip(detail.get("resolved_ip") or "", resolve_hostname=False) or _extract_public_ip(
        row.resolved_target,
        resolve_hostname=False,
    )
    target = _build_target(target_label or row.resolved_target, target_ip, resolve_hostname=False)
    return {
        "eventId": "%s-%s" % (protocol, row.id),
        "kind": "protocol_anomaly",
        "protocol": protocol,
        "severity": severity,
        "confidenceTier": "protocol_anomaly",
        "confidenceLabel": "协议异常",
        "title": "%s: %s" % (target_label or row.resolved_target or protocol.upper(), summary),
        "summary": summary,
        "riskType": "",
        "targetLabel": target_label or row.resolved_target or "",
        "domainLabel": target_label or row.resolved_target or "",
        "targetIp": target["ip"],
        "targetGeoLabel": target["geoLabel"],
        "targetLng": target["lng"],
        "targetLat": target["lat"],
        "sourceRegionCode": source["regionCode"],
        "sourceRegionName": source["regionName"],
        "sourceLng": source["lng"],
        "sourceLat": source["lat"],
        "nodeCode": source["nodeCode"],
        "nodeName": source["nodeName"],
        "resultCode": result_code or row.error_code,
        "detectedAt": row.create_time.isoformat() if row.create_time else "",
        "drilldownUrl": drilldown_url,
    }


def _build_execution_events(since, protocol_code, regions, nodes):
    if protocol_code == "dns":
        return []
    protocols = SUPPORTED_PROTOCOLS - {"all", "dns"}
    if protocol_code != "all":
        protocols = {protocol_code}
    queryset = (
        NetProbeExecutionRegion.objects.select_related(
            "execution__task",
            "region",
            "node",
            "http_result",
            "ping_result",
            "mtr_result",
            "traceroute_result",
        )
        .filter(create_time__gte=since, execution__task__protocol__in=list(protocols))
        .order_by("-create_time")[:240]
    )
    events = []
    for row in queryset:
        protocol = row.execution.task.protocol
        source = _build_source(row.region.code if row.region else "global", row.node.code if row.node else "", regions, nodes)
        if protocol == "http" and hasattr(row, "http_result"):
            detail = {"httpStatus": row.http_result.http_status, "totalMs": row.http_result.total_ms}
        elif protocol == "ping" and hasattr(row, "ping_result"):
            detail = {"lossPct": row.ping_result.loss_pct, "avgMs": row.ping_result.avg_ms}
        elif protocol == "mtr" and hasattr(row, "mtr_result"):
            detail = {
                "destination_reached": row.mtr_result.destination_reached,
                "packet_loss_pct": row.mtr_result.packet_loss_pct,
                "avg_latency_ms": row.mtr_result.avg_latency_ms,
            }
        elif protocol == "traceroute" and hasattr(row, "traceroute_result"):
            detail = {
                "destination_reached": row.traceroute_result.destination_reached,
                "hop_count": row.traceroute_result.hop_count,
                "resolved_ip": row.traceroute_result.resolved_ip,
            }
        else:
            detail = {}
        event = _build_protocol_event(
            protocol,
            row,
            detail,
            source,
            "/network-probe/result/%s" % row.execution_id,
            row.execution.task.target_display or row.execution.task.target,
            row.error_code,
        )
        if event:
            events.append(event)
    return events


def _build_batch_events(since, protocol_code, regions, nodes):
    if protocol_code == "dns":
        return []
    protocols = SUPPORTED_PROTOCOLS - {"all", "dns"}
    if protocol_code != "all":
        protocols = {protocol_code}
    queryset = (
        NetProbeBatchResult.objects.select_related("execution", "region", "node")
        .filter(create_time__gte=since, protocol__in=list(protocols))
        .order_by("-create_time")[:240]
    )
    events = []
    for row in queryset:
        source = _build_source(row.region.code if row.region else "global", row.node.code if row.node else "", regions, nodes)
        event = _build_protocol_event(
            row.protocol,
            row,
            row.detail or {},
            source,
            "/network-probe/batch-result/%s?resultId=%s&keyword=%s" % (row.execution_id, row.id, row.target),
            row.target,
            row.result_code or row.error_code,
        )
        if event:
            events.append(event)
    return events


def _build_risk_events(since, environment, protocol_code, regions, nodes, limit=None):
    events = sorted(
        _build_dns_events(since, environment, protocol_code, regions, nodes)
        + _build_execution_events(since, protocol_code, regions, nodes)
        + _build_batch_events(since, protocol_code, regions, nodes),
        key=lambda item: item["detectedAt"],
        reverse=True,
    )
    if limit is not None:
        return events[:limit]
    return events


def _build_probe_points_from_events(events, regions, nodes):
    region_counter = Counter(event.get("sourceRegionName") or "" for event in events if event.get("sourceRegionName"))
    points = []
    for region in regions.values():
        related_count = region_counter.get(region.name, 0)
        online_nodes = [
            node for node in nodes.values() if node.region_id == region.id and node.status == NetProbeNode.STATUS_ONLINE
        ]
        points.append(
            {
                "name": region.name,
                "regionCode": region.code,
                "value": [region.map_lng, region.map_lat, max(related_count, 1)],
                "riskCount": related_count,
                "onlineNodeCount": len(online_nodes),
                "drilldownUrl": "/network-probe/agents",
            }
        )
    return points


def _build_dns_result_layer(events):
    arcs = []
    hotspots = {}
    last_detected_at = None
    for event in events:
        detected_at = event.get("detectedAt") or ""
        if detected_at and (last_detected_at is None or detected_at > last_detected_at):
            last_detected_at = detected_at
        if event.get("targetLng") is None or event.get("targetLat") is None:
            continue
        arcs.append(
            {
                "coords": [[event["sourceLng"], event["sourceLat"]], [event["targetLng"], event["targetLat"]]],
                "severity": event["severity"],
                "riskType": event["riskType"],
                "confidenceLabel": event["confidenceLabel"],
                "targetLabel": event["targetLabel"],
                "targetIp": event["targetIp"],
                "targetGeoLabel": event["targetGeoLabel"],
                "sourceRegionName": event["sourceRegionName"],
                "summary": event["summary"],
                "detectedAt": detected_at,
                "drilldownUrl": event["drilldownUrl"],
                "domainLabel": event["domainLabel"],
            }
        )
        hotspot_key = "%s,%s" % (event["targetLng"], event["targetLat"])
        hotspot = hotspots.setdefault(
            hotspot_key,
            {
                "name": event["targetGeoLabel"] or event["targetIp"] or event["targetLabel"],
                "value": [event["targetLng"], event["targetLat"], 0],
                "events": 0,
                "severity": event["severity"],
                "riskType": event["riskType"],
                "confidenceLabel": event["confidenceLabel"],
                "targetLabel": event["targetLabel"],
                "targetIp": event["targetIp"],
                "targetGeoLabel": event["targetGeoLabel"],
                "sourceRegionName": event["sourceRegionName"],
                "summary": event["summary"],
                "detectedAt": detected_at,
                "drilldownUrl": event["drilldownUrl"],
                "domainLabel": event["domainLabel"],
                "severityScore": 2 if event["severity"] == "high" else 1,
            },
        )
        hotspot["value"][2] += 1
        hotspot["events"] += 1
        severity_score = 2 if event["severity"] == "high" else 1
        if severity_score > hotspot.get("severityScore", 0):
            hotspot.update(
                {
                    "severity": event["severity"],
                    "riskType": event["riskType"],
                    "confidenceLabel": event["confidenceLabel"],
                    "targetLabel": event["targetLabel"],
                    "targetIp": event["targetIp"],
                    "targetGeoLabel": event["targetGeoLabel"],
                    "sourceRegionName": event["sourceRegionName"],
                    "summary": event["summary"],
                    "detectedAt": detected_at,
                    "drilldownUrl": event["drilldownUrl"],
                    "domainLabel": event["domainLabel"],
                    "severityScore": severity_score,
                }
            )
    hotspot_rows = list(hotspots.values())[:80]
    arc_rows = arcs[:120]
    return {
        "hotspots": hotspot_rows,
        "arcs": arc_rows,
        "summary": {
            "riskEventCount": len(events),
            "hotspotCount": len(hotspot_rows),
            "arcCount": len(arc_rows),
            "lastDetectedAt": last_detected_at,
        },
    }


def _filter_batch_protocols(protocol_code):
    if protocol_code == "dns":
        return []
    batch_protocols = sorted(SUPPORTED_PROTOCOLS - {"all", "dns"})
    if protocol_code == "all":
        return batch_protocols
    if protocol_code in batch_protocols:
        return [protocol_code]
    return []


def _build_success_rate():
    since = timezone.now() - timedelta(hours=24)
    dns_total = DnsBatchScanResult.objects.filter(create_time__gte=since).count()
    dns_success = DnsBatchScanResult.objects.filter(create_time__gte=since, status="normal").count()
    single_total = NetProbeExecutionRegion.objects.filter(create_time__gte=since).count()
    single_success = NetProbeExecutionRegion.objects.filter(create_time__gte=since, success=True).count()
    batch_total = NetProbeBatchResult.objects.filter(create_time__gte=since).count()
    batch_success = NetProbeBatchResult.objects.filter(create_time__gte=since, success=True).count()
    total = dns_total + single_total + batch_total
    success = dns_success + single_success + batch_success
    return round((success / total) * 100, 2) if total else 100.0


def _build_recent_runs(since):
    recent_dns = DnsBatchScanJob.objects.filter(create_time__gte=since).order_by("-id")[:5]
    recent_exec = NetProbeExecution.objects.select_related("task").filter(create_time__gte=since).order_by("-id")[:5]
    recent_batch = NetProbeBatchExecution.objects.select_related("task").filter(create_time__gte=since).order_by("-id")[:5]
    rows = []
    for item in recent_dns:
        rows.append({"kind": "dns_scan", "title": "DNS 批量扫描 #%s" % item.id, "status": item.status, "time": item.create_time, "summary": item.summary_message})
    for item in recent_exec:
        rows.append({"kind": item.task.protocol, "title": "%s 单次拨测 #%s" % (item.task.protocol.upper(), item.id), "status": item.status, "time": item.create_time, "summary": item.summary_message})
    for item in recent_batch:
        rows.append({"kind": item.task.protocol, "title": "%s 批量拨测 #%s" % (item.task.protocol.upper(), item.id), "status": item.status, "time": item.create_time, "summary": item.summary_message})
    rows.sort(key=lambda row: row["time"] or timezone.now(), reverse=True)
    return [{"kind": row["kind"], "title": row["title"], "status": row["status"], "time": row["time"], "summary": row["summary"]} for row in rows[:10]]


def build_risk_board_meta():
    meta = build_meta_payload()
    return {
        "filters": {
            "windows": [
                {"code": "1h", "name": "1 小时"},
                {"code": "24h", "name": "24 小时"},
                {"code": "7d", "name": "7 天"},
                {"code": "30d", "name": "30 天"},
                {"code": "90d", "name": "90 天"},
            ],
            "protocols": [
                {"code": "all", "name": "全部"},
                {"code": "dns", "name": "DNS"},
                {"code": "http", "name": "HTTP"},
                {"code": "ping", "name": "PING"},
                {"code": "mtr", "name": "MTR"},
                {"code": "traceroute", "name": "Traceroute"},
            ],
            "environments": [
                {"code": "prod", "name": "生产"},
                {"code": "lab", "name": "靶场"},
            ],
        },
        "defaults": {"window": "30d", "protocol": "dns", "environment": "prod", "refreshSeconds": 30},
        "supports": {"echartsGl": True, "globe": True},
        "regions": meta["regions"],
        "nodes": meta["nodes"],
    }


def build_risk_board_overview(window_code="24h", protocol_code="all", environment="prod"):
    normalized_window = _normalize_window(window_code)
    normalized_protocol = _normalize_protocol(protocol_code)
    cache_key = _build_overview_cache_key(normalized_window, normalized_protocol, environment)
    cached_payload = cache.get(cache_key)
    if cached_payload is not None:
        return cached_payload
    since = timezone.now() - timedelta(hours=WINDOW_HOURS[normalized_window])
    regions = _region_map()
    nodes = _node_map()
    events = _build_risk_events(since, environment, normalized_protocol, regions, nodes)

    protocol_counter = Counter()
    severity_counter = Counter()
    confidence_counter = Counter()
    region_counter = Counter()
    domain_counter = Counter()
    target_counter = Counter()
    timeline_counter = Counter()
    arcs = []
    hotspots = {}
    for event in events:
        protocol_counter[event["protocol"]] += 1
        severity_counter[event["severity"] or "medium"] += 1
        confidence_key = event["confidenceTier"] or "protocol_anomaly"
        confidence_counter[confidence_key] += 1
        region_counter[event["sourceRegionName"]] += 1
        if event["domainLabel"]:
            domain_counter[event["domainLabel"]] += 1
        if event["targetLabel"]:
            target_counter[event["targetLabel"]] += 1
        timeline_counter[_timeline_key(_parse_detected_at(event["detectedAt"]), normalized_window)] += 1
        if event["targetLng"] is not None and event["targetLat"] is not None:
            arcs.append(
                {
                    "coords": [[event["sourceLng"], event["sourceLat"]], [event["targetLng"], event["targetLat"]]],
                    "severity": event["severity"],
                    "protocol": event["protocol"],
                    "eventId": event["eventId"],
                    "title": event["title"],
                    "summary": event["summary"],
                    "riskType": event["riskType"],
                    "confidenceLabel": event["confidenceLabel"],
                    "targetLabel": event["targetLabel"],
                    "targetIp": event["targetIp"],
                    "targetGeoLabel": event["targetGeoLabel"],
                    "domainLabel": event["domainLabel"],
                    "sourceRegionName": event["sourceRegionName"],
                    "detectedAt": event["detectedAt"],
                    "drilldownUrl": event["drilldownUrl"],
                }
            )
            hotspot_key = "%s,%s" % (event["targetLng"], event["targetLat"])
            hotspot = hotspots.setdefault(
                hotspot_key,
                {
                    "name": event["targetGeoLabel"] or event["targetIp"] or event["targetLabel"],
                    "value": [event["targetLng"], event["targetLat"], 0],
                    "events": 0,
                    "severity": event["severity"],
                    "protocol": event["protocol"],
                    "title": event["title"],
                    "summary": event["summary"],
                    "riskType": event["riskType"],
                    "confidenceLabel": event["confidenceLabel"],
                    "targetLabel": event["targetLabel"],
                    "targetIp": event["targetIp"],
                    "targetGeoLabel": event["targetGeoLabel"],
                    "domainLabel": event["domainLabel"],
                    "sourceRegionName": event["sourceRegionName"],
                    "detectedAt": event["detectedAt"],
                    "drilldownUrl": event["drilldownUrl"],
                    "severityScore": 2 if event["severity"] == "high" else 1,
                },
            )
            hotspot["value"][2] += 1
            hotspot["events"] += 1
            severity_score = 2 if event["severity"] == "high" else 1
            if severity_score > hotspot.get("severityScore", 0):
                hotspot.update(
                    {
                        "severity": event["severity"],
                        "protocol": event["protocol"],
                        "title": event["title"],
                        "summary": event["summary"],
                        "riskType": event["riskType"],
                        "confidenceLabel": event["confidenceLabel"],
                        "targetLabel": event["targetLabel"],
                        "targetIp": event["targetIp"],
                        "targetGeoLabel": event["targetGeoLabel"],
                        "domainLabel": event["domainLabel"],
                        "sourceRegionName": event["sourceRegionName"],
                        "detectedAt": event["detectedAt"],
                        "drilldownUrl": event["drilldownUrl"],
                        "severityScore": severity_score,
                    }
                )

    points = []
    for region in regions.values():
        related_count = region_counter.get(region.name, 0)
        online_nodes = [node for node in nodes.values() if node.region_id == region.id and node.status == NetProbeNode.STATUS_ONLINE]
        points.append(
            {
                "name": region.name,
                "regionCode": region.code,
                "value": [region.map_lng, region.map_lat, max(related_count, 1)],
                "riskCount": related_count,
                "onlineNodeCount": len(online_nodes),
                "drilldownUrl": "/network-probe/agents",
            }
        )

    dns_high_confidence = sum(1 for event in events if event["protocol"] == "dns" and event["confidenceTier"] == "high_confidence")
    protocol_anomaly_count = sum(1 for event in events if event["protocol"] != "dns")
    payload = {
        "filters": {"window": normalized_window, "protocol": normalized_protocol, "environment": environment},
        "kpis": {
            "totalRiskCount": len(events),
            "activeNodeCount": NetProbeNode.objects.filter(status=NetProbeNode.STATUS_ONLINE, is_schedulable=True).count(),
            "impactedRegionCount": len({event["sourceRegionCode"] for event in events}),
            "successRate24h": _build_success_rate(),
            "dnsHighConfidenceCount": dns_high_confidence,
            "protocolAnomalyCount": protocol_anomaly_count,
        },
        "globe": {"points": points, "arcs": arcs[:120], "hotspots": list(hotspots.values())[:80]},
        "charts": {
            "protocolDistribution": _build_distribution(protocol_counter),
            "severityDistribution": _build_distribution(severity_counter),
            "confidenceDistribution": _build_distribution(confidence_counter),
            "timeline": [{"name": key, "value": value} for key, value in sorted(timeline_counter.items()) if key],
        },
        "rankings": {
            "topRiskDomains": [{"name": key, "value": value, "drilldownUrl": "/network-probe/dns-trust?keyword=%s" % key} for key, value in domain_counter.most_common(8)],
            "topRiskRegions": [{"name": key, "value": value, "drilldownUrl": "/network-probe/agents"} for key, value in region_counter.most_common(8)],
            "topAnomalyTargets": [{"name": key, "value": value} for key, value in target_counter.most_common(8)],
        },
        "events": {"stream": events[:20], "recentRuns": _build_recent_runs(since)},
        "riskTypes": _build_risk_type_payload(events),
        "links": {
            "dnsTrust": "/network-probe/dns-trust",
            "dnsScans": "/network-probe/dns-trust/scans",
            "agents": "/network-probe/agents",
            "networkProbe": "/network-probe",
        },
    }
    cache.set(cache_key, payload, RISK_BOARD_OVERVIEW_CACHE_TTL)
    return payload


def build_risk_board_node_distribution(window_code="24h", protocol_code="all", environment="prod"):
    normalized_window = _normalize_window(window_code)
    normalized_protocol = _normalize_protocol(protocol_code)
    cache_key = _build_node_distribution_cache_key(normalized_window, normalized_protocol, environment)
    cached_payload = cache.get(cache_key)
    if cached_payload is not None:
        return cached_payload

    since = timezone.now() - timedelta(hours=WINDOW_HOURS[normalized_window])
    regions = _region_map()
    nodes = _node_map()
    events = _build_risk_events(since, environment, normalized_protocol, regions, nodes)

    region_risk_counter = Counter()
    node_risk_counter = Counter()
    region_last_detected = {}
    node_last_detected = {}
    for event in events:
        region_code = event.get("sourceRegionCode") or "global"
        node_code = event.get("nodeCode") or ""
        detected_at = event.get("detectedAt") or ""
        region_risk_counter[region_code] += 1
        if node_code:
            node_risk_counter[node_code] += 1
        if detected_at and (region_code not in region_last_detected or detected_at > region_last_detected[region_code]):
            region_last_detected[region_code] = detected_at
        if node_code and detected_at and (node_code not in node_last_detected or detected_at > node_last_detected[node_code]):
            node_last_detected[node_code] = detected_at

    status_counter = Counter()
    region_rows = []
    for region in regions.values():
        region_nodes = [item for item in nodes.values() if item.region_id == region.id]
        node_status_counter = Counter(node.status for node in region_nodes)
        region_rows.append(
            {
                "regionCode": region.code,
                "regionName": region.name,
                "riskCount": region_risk_counter.get(region.code, 0),
                "onlineNodeCount": node_status_counter.get(NetProbeNode.STATUS_ONLINE, 0),
                "offlineNodeCount": node_status_counter.get(NetProbeNode.STATUS_OFFLINE, 0),
                "maintenanceNodeCount": node_status_counter.get(NetProbeNode.STATUS_MAINTENANCE, 0),
                "lastDetectedAt": region_last_detected.get(region.code),
                "drilldownUrl": "/network-probe/agents",
            }
        )

    node_rows = []
    for node in nodes.values():
        status_counter[node.status] += 1
        node_rows.append(
            {
                "nodeCode": node.code,
                "nodeName": node.name,
                "regionCode": node.region.code if node.region else "",
                "regionName": node.region.name if node.region else "未分配",
                "status": node.status,
                "transport": node.transport,
                "isSchedulable": bool(node.is_schedulable),
                "riskCount": node_risk_counter.get(node.code, 0),
                "lastDetectedAt": node_last_detected.get(node.code),
                "drilldownUrl": "/network-probe/agents",
            }
        )

    region_rows.sort(key=lambda item: (-item["riskCount"], item["regionName"]))
    node_rows.sort(key=lambda item: (-item["riskCount"], item["regionName"], item["nodeName"]))
    payload = {
        "filters": {"window": normalized_window, "protocol": normalized_protocol, "environment": environment},
        "summary": {
            "totalRiskCount": len(events),
            "activeNodeCount": NetProbeNode.objects.filter(status=NetProbeNode.STATUS_ONLINE, is_schedulable=True).count(),
            "onlineNodeCount": status_counter.get(NetProbeNode.STATUS_ONLINE, 0),
            "offlineNodeCount": status_counter.get(NetProbeNode.STATUS_OFFLINE, 0),
            "maintenanceNodeCount": status_counter.get(NetProbeNode.STATUS_MAINTENANCE, 0),
            "impactedRegionCount": sum(1 for item in region_rows if item["riskCount"] > 0),
            "lastDetectedAt": events[0]["detectedAt"] if events else None,
        },
        "regions": region_rows,
        "nodes": node_rows,
        "charts": {
            "nodeStatusDistribution": [
                {"name": "在线", "value": status_counter.get(NetProbeNode.STATUS_ONLINE, 0)},
                {"name": "离线", "value": status_counter.get(NetProbeNode.STATUS_OFFLINE, 0)},
                {"name": "维护", "value": status_counter.get(NetProbeNode.STATUS_MAINTENANCE, 0)},
            ],
            "regionRiskDistribution": [
                {
                    "name": item["regionName"],
                    "value": item["riskCount"],
                    "drilldownUrl": item["drilldownUrl"],
                }
                for item in region_rows[:8]
            ],
            "nodeRiskRanking": [
                {
                    "name": item["nodeName"],
                    "value": item["riskCount"],
                    "nodeCode": item["nodeCode"],
                    "drilldownUrl": item["drilldownUrl"],
                }
                for item in node_rows[:10]
            ],
        },
        "links": {
            "agents": "/network-probe/agents",
            "networkProbe": "/network-probe",
        },
    }
    cache.set(cache_key, payload, RISK_BOARD_OVERVIEW_CACHE_TTL)
    return payload


def build_risk_board_globe_layers(window_code="24h", environment="prod"):
    normalized_window = _normalize_window(window_code)
    cache_key = _build_globe_layers_cache_key(normalized_window, environment)
    cached_payload = cache.get(cache_key)
    if cached_payload is not None:
        return cached_payload

    since = timezone.now() - timedelta(hours=WINDOW_HOURS[normalized_window])
    regions = _region_map()
    nodes = _node_map()
    dns_events = _build_dns_events(since, environment, "dns", regions, nodes)
    payload = {
        "filters": {"window": normalized_window, "environment": environment},
        "probeLayer": {
            "points": _build_probe_points_from_events(dns_events, regions, nodes),
        },
        "resultLayer": _build_dns_result_layer(dns_events),
        "links": {
            "agents": "/network-probe/agents",
            "dnsScans": "/network-probe/dns-trust/scans",
        },
    }
    cache.set(cache_key, payload, RISK_BOARD_OVERVIEW_CACHE_TTL)
    return payload


def build_risk_board_batch_risk_overview(window_code="24h", protocol_code="all", environment="prod"):
    normalized_window = _normalize_window(window_code)
    normalized_protocol = _normalize_protocol(protocol_code)
    cache_key = _build_batch_risk_overview_cache_key(normalized_window, normalized_protocol, environment)
    cached_payload = cache.get(cache_key)
    if cached_payload is not None:
        return cached_payload

    since = timezone.now() - timedelta(hours=WINDOW_HOURS[normalized_window])
    batch_protocols = _filter_batch_protocols(normalized_protocol)
    regions = _region_map()
    nodes = _node_map()
    if not batch_protocols:
        payload = {
            "filters": {"window": normalized_window, "protocol": normalized_protocol, "environment": environment},
            "summary": {
                "executionCount": 0,
                "successResultCount": 0,
                "failedResultCount": 0,
                "riskEventCount": 0,
                "avgLatencyMs": None,
                "lastFinishedAt": None,
            },
            "latestExecutions": [],
            "charts": {
                "successFailure": [
                    {"name": "成功", "value": 0},
                    {"name": "失败", "value": 0},
                ],
                "resultCodeDistribution": [],
                "protocolDistribution": [],
            },
            "rankings": {"slowTargets": [], "anomalyTargets": []},
            "events": {"stream": []},
            "links": {
                "batchTasks": "/network-probe/batch",
                "batchHistory": "/network-probe/batch-history",
            },
        }
        cache.set(cache_key, payload, RISK_BOARD_OVERVIEW_CACHE_TTL)
        return payload

    result_queryset = (
        NetProbeBatchResult.objects.select_related("execution", "execution__task", "region", "node")
        .filter(create_time__gte=since, protocol__in=batch_protocols)
        .order_by("-id")
    )
    results = list(result_queryset[:600])
    batch_events = _build_batch_events(since, normalized_protocol, regions, nodes)
    success_result_count = sum(1 for item in results if item.success)
    failed_result_count = sum(1 for item in results if not item.success)
    latency_values = [item.latency_ms for item in results if item.latency_ms is not None]
    code_counter = Counter(item.result_code or item.error_code or "--" for item in results if (item.result_code or item.error_code))
    protocol_counter = Counter(str(item.protocol or "").upper() for item in results if item.protocol)
    anomaly_target_counter = Counter(item.target for item in results if not item.success and item.target)

    execution_queryset = (
        NetProbeBatchExecution.objects.select_related("task")
        .filter(results__create_time__gte=since, results__protocol__in=batch_protocols)
        .distinct()
        .order_by("-id")
    )
    execution_count = execution_queryset.count()
    recent_execution_queryset = execution_queryset[:8]
    latest_executions = []
    for execution in recent_execution_queryset:
        execution_results = list(execution.results.filter(create_time__gte=since, protocol__in=batch_protocols)[:600])
        execution_latency_values = [item.latency_ms for item in execution_results if item.latency_ms is not None]
        execution_success_count = sum(1 for item in execution_results if item.success)
        execution_failed_count = sum(1 for item in execution_results if not item.success)
        latest_executions.append(
            {
                "executionId": execution.id,
                "executionNo": execution.execution_no,
                "taskId": execution.task_id,
                "taskNo": execution.task.task_no if execution.task else "",
                "protocol": (execution.task.protocol if execution.task else "") or "all",
                "status": execution.status,
                "startedAt": execution.started_at,
                "finishedAt": execution.finished_at,
                "successCount": execution_success_count,
                "failedCount": execution_failed_count,
                "avgLatencyMs": round(sum(execution_latency_values) / len(execution_latency_values), 2)
                if execution_latency_values
                else execution.avg_latency_ms,
                "summaryMessage": execution.summary_message,
                "drilldownUrl": "/network-probe/batch-result/%s" % execution.id,
            }
        )
    latest_executions.sort(
        key=lambda item: (
            -int(item["failedCount"] or 0),
            -(float(item["avgLatencyMs"] or 0)),
            -((item["finishedAt"] or item["startedAt"] or timezone.now()).timestamp()),
        ),
    )

    slow_targets = []
    for item in sorted([row for row in results if row.latency_ms is not None], key=lambda row: row.latency_ms, reverse=True)[:10]:
        slow_targets.append(
            {
                "id": item.id,
                "executionId": item.execution_id,
                "target": item.target,
                "protocol": item.protocol,
                "latencyMs": item.latency_ms,
                "resultCode": item.result_code,
                "status": item.status,
                "drilldownUrl": "/network-probe/batch-result/%s?resultId=%s&keyword=%s" % (item.execution_id, item.id, item.target),
            }
        )

    payload = {
        "filters": {"window": normalized_window, "protocol": normalized_protocol, "environment": environment},
        "summary": {
            "executionCount": execution_count,
            "successResultCount": success_result_count,
            "failedResultCount": failed_result_count,
            "riskEventCount": len(batch_events),
            "avgLatencyMs": round(sum(latency_values) / len(latency_values), 2) if latency_values else None,
            "lastFinishedAt": next((item["finishedAt"] or item["startedAt"] for item in latest_executions if item["finishedAt"] or item["startedAt"]), None),
        },
        "latestExecutions": latest_executions,
        "charts": {
            "successFailure": [
                {"name": "成功", "value": success_result_count},
                {"name": "失败", "value": failed_result_count},
            ],
            "resultCodeDistribution": [
                {"label": key, "count": value} for key, value in code_counter.most_common(10)
            ],
            "protocolDistribution": [
                {"label": key, "count": value} for key, value in protocol_counter.most_common()
            ],
        },
        "rankings": {
            "slowTargets": slow_targets,
            "anomalyTargets": [
                {
                    "name": key,
                    "value": value,
                    "drilldownUrl": "/network-probe/batch-history",
                }
                for key, value in anomaly_target_counter.most_common(10)
            ],
        },
        "events": {"stream": batch_events[:20]},
        "links": {
            "batchTasks": "/network-probe/batch",
            "batchHistory": "/network-probe/batch-history",
        },
    }
    cache.set(cache_key, payload, RISK_BOARD_OVERVIEW_CACHE_TTL)
    return payload


def build_risk_board_dates(days=7):
    today = timezone.localdate()
    return {
        "dates": [
            {"date": (today - timedelta(days=offset)).isoformat()}
            for offset in range(days - 1, -1, -1)
        ]
    }


def build_risk_board_overview_by_date(date, protocols="all", environment="prod"):
    start = timezone.make_aware(datetime.combine(date, datetime.min.time()))
    end = start + timedelta(days=1)
    normalized_protocol = _normalize_protocol(protocols)
    regions = _region_map()
    nodes = _node_map()
    events = []
    for item in _build_risk_events(start, environment, normalized_protocol, regions, nodes):
        detected_at = _parse_detected_at(item.get("detectedAt"))
        if detected_at is not None and detected_at < end:
            events.append(item)
        if len(events) >= 160:
            break
    return {
        "date": date.isoformat(),
        "protocol": normalized_protocol,
        "environment": environment,
        "eventCount": len(events),
        "events": events[:20],
    }
