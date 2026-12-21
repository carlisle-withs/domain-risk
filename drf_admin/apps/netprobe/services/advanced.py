# -*- coding: utf-8 -*-
"""P1/P2 扩展分析能力：解析服务质量评估、DNS 流量统计异常检测、被动测量隐私脱敏与分布式融合。"""
import hashlib
import json
import math
import statistics
from collections import OrderedDict, defaultdict
from datetime import timedelta

from django.utils import timezone

from dnsrisk.models import DnsObservationSnapshot


def _percentile(values, pct):
    ordered = sorted(float(item) for item in values if item is not None)
    if not ordered:
        return None
    index = max(0, min(len(ordered) - 1, int(math.ceil(len(ordered) * float(pct) / 100.0)) - 1))
    return round(ordered[index], 2)


def evaluate_dns_service_quality(environment="prod", window_hours=24, fqdn=None):
    """基于观测快照评估各解析器/DNS 服务的解析质量与高可用性。"""
    window_hours = max(1, min(int(window_hours or 24), 720))
    since = timezone.now() - timedelta(hours=window_hours)
    queryset = DnsObservationSnapshot.objects.filter(create_time__gte=since)
    if environment and environment != "all":
        queryset = queryset.filter(host__domain__environment=environment)
    if fqdn:
        queryset = queryset.filter(fqdn__iexact=str(fqdn).strip().lower().rstrip("."))
    rows = list(
        queryset.only(
            "id", "resolver_ip", "status", "rcode", "error_kind", "latency_ms", "node_code", "region_code"
        )
    )
    grouped = defaultdict(list)
    for row in rows:
        key = str(row.resolver_ip or "unknown").strip() or "unknown"
        grouped[key].append(row)

    resolvers = []
    for resolver, items in sorted(grouped.items()):
        total = len(items)
        success = len([item for item in items if str(item.status or "").lower() == "success" and str(item.rcode or "").upper() in {"", "NOERROR"}])
        timeout = len([item for item in items if str(item.error_kind or "").lower() == "timeout" or str(item.rcode or "").upper() == "TIMEOUT"])
        failed = total - success
        latencies = [item.latency_ms for item in items if item.latency_ms is not None]
        success_rate = round(success / total, 4) if total else 0.0
        timeout_rate = round(timeout / total, 4) if total else 0.0
        avg_latency = round(statistics.mean(latencies), 2) if latencies else None
        p95_latency = _percentile(latencies, 95)
        latency_penalty = max(0.0, ((avg_latency or 0.0) - 200.0) / 50.0) * 4.0
        error_penalty = (1.0 - success_rate) * 60.0 + timeout_rate * 20.0
        score = round(max(0.0, min(100.0, 100.0 - error_penalty - latency_penalty)), 2)
        high_availability = bool(total >= 3 and score >= 80.0 and success_rate >= 0.95 and timeout_rate <= 0.05)
        resolvers.append(
            {
                "resolver": resolver,
                "sampleCount": total,
                "successCount": success,
                "failureCount": failed,
                "timeoutCount": timeout,
                "successRate": success_rate,
                "failureRate": round(failed / total, 4) if total else 0.0,
                "timeoutRate": timeout_rate,
                "avgLatencyMs": avg_latency,
                "p95LatencyMs": p95_latency,
                "qualityScore": score,
                "highAvailability": high_availability,
                "nodes": sorted({str(item.node_code or item.region_code or "") for item in items if item.node_code or item.region_code}),
            }
        )
    avg_score = round(statistics.mean([item["qualityScore"] for item in resolvers]), 2) if resolvers else None
    return {
        "environment": environment or "all",
        "windowHours": window_hours,
        "generatedAt": timezone.now().isoformat(),
        "sampleCount": len(rows),
        "resolverCount": len(resolvers),
        "summary": {
            "avgQualityScore": avg_score,
            "highAvailabilityCount": len([item for item in resolvers if item["highAvailability"]]),
            "degradedCount": len([item for item in resolvers if item["qualityScore"] < 60]),
        },
        "resolvers": resolvers,
    }


def detect_dns_traffic_anomalies(environment="prod", window_hours=24, z_threshold=3.0, fqdn=None):
    """基于历史统计分布识别 DNS 延迟、错误率等流量异常（统计/机器学习异常检测基础）。"""
    window_hours = max(1, min(int(window_hours or 24), 720))
    z_threshold = max(1.0, float(z_threshold or 3.0))
    since = timezone.now() - timedelta(hours=window_hours)
    queryset = DnsObservationSnapshot.objects.filter(create_time__gte=since)
    if environment and environment != "all":
        queryset = queryset.filter(host__domain__environment=environment)
    if fqdn:
        queryset = queryset.filter(fqdn__iexact=str(fqdn).strip().lower().rstrip("."))
    snapshots = list(
        queryset.select_related("host", "host__domain").only(
            "id", "host_id", "fqdn", "zone_domain", "status", "rcode", "error_kind", "latency_ms",
            "unique_ip_set_text", "ns_name_list_text", "create_time",
        ).order_by("create_time", "id")
    )
    grouped = defaultdict(list)
    for snapshot in snapshots:
        grouped[snapshot.fqdn or snapshot.zone_domain or "unknown"].append(snapshot)
    anomalies = []
    for fqdn, items in grouped.items():
        latencies = [float(item.latency_ms) for item in items if item.latency_ms is not None]
        if len(latencies) >= 5:
            mean = statistics.mean(latencies)
            std = statistics.pstdev(latencies)
            if std > 0:
                for snapshot in items:
                    if snapshot.latency_ms is None:
                        continue
                    z_score = (float(snapshot.latency_ms) - mean) / std
                    if abs(z_score) >= z_threshold:
                        anomalies.append(
                            {
                                "fqdn": fqdn,
                                "snapshotId": snapshot.id,
                                "metric": "latency_ms",
                                "observed": round(float(snapshot.latency_ms), 2),
                                "baselineMean": round(mean, 2),
                                "baselineStd": round(std, 2),
                                "zScore": round(z_score, 2),
                                "severity": "high" if abs(z_score) >= z_threshold + 1 else "medium",
                                "reason": "latency_statistical_anomaly",
                                "detectedAt": snapshot.create_time.isoformat() if snapshot.create_time else None,
                            }
                        )
        # 错误/超时率异常：同一主机近期错误率明显偏高
        if len(items) >= 5:
            error_count = len([
                item for item in items
                if str(item.status or "").lower() != "success"
                or str(item.rcode or "").upper() in {"TIMEOUT", "SERVFAIL", "REFUSED", "NXDOMAIN"}
            ])
            error_rate = error_count / len(items)
            if error_rate >= 0.5:
                anomalies.append(
                    {
                        "fqdn": fqdn,
                        "snapshotId": items[-1].id,
                        "metric": "error_rate",
                        "observed": round(error_rate, 4),
                        "baselineMean": None,
                        "baselineStd": None,
                        "zScore": None,
                        "severity": "high" if error_rate >= 0.8 else "medium",
                        "reason": "high_error_rate_anomaly",
                        "detectedAt": items[-1].create_time.isoformat() if items[-1].create_time else None,
                    }
                )
    anomalies.sort(key=lambda item: (item.get("detectedAt") or "", item.get("fqdn") or ""), reverse=True)
    return {
        "environment": environment or "all",
        "windowHours": window_hours,
        "zThreshold": z_threshold,
        "generatedAt": timezone.now().isoformat(),
        "snapshotCount": len(snapshots),
        "hostCount": len(grouped),
        "anomalyCount": len(anomalies),
        "anomalies": anomalies[:500],
        "method": "statistical_zscore_and_error_rate_baseline",
    }


def _privacy_hash(value, salt=""):
    raw = ("%s:%s" % (salt or "", value or "")).encode("utf-8", "ignore")
    return hashlib.sha256(raw).hexdigest()[:16]


def _mask_domain(domain, salt=""):
    value = str(domain or "").strip().rstrip(".").lower()
    if not value:
        return {"domainHash": "", "domainSuffix": ""}
    labels = value.split(".")
    suffix = ".".join(labels[-2:]) if len(labels) >= 2 else value
    return {"domainHash": _privacy_hash(value, salt), "domainSuffix": suffix if len(labels) > 2 else ""}


def desensitize_passive_event(event, salt=""):
    """对被动测量事件做隐私脱敏：IP 哈希化、域名哈希化、去除客户端原始标识。"""
    event = event or {}
    domain_raw = str(event.get("queryDomain") or event.get("query_domain") or event.get("domain") or "").strip()
    masked_domain = _mask_domain(domain_raw, salt)
    client_ip = str(event.get("clientIp") or event.get("client_ip") or "").strip()
    server_ip = str(event.get("serverIp") or event.get("server_ip") or "").strip()
    return {
        "domainHash": masked_domain["domainHash"],
        "domainSuffix": masked_domain["domainSuffix"],
        "queryType": str(event.get("queryType") or event.get("query_type") or "").upper()[:16],
        "rcode": str(event.get("rcode") or "").upper()[:16],
        "alertType": str(event.get("alertType") or event.get("alert_type") or "")[:64],
        "serverIpHash": _privacy_hash(server_ip, salt) if server_ip else "",
        "clientIpHash": _privacy_hash(client_ip, salt) if client_ip else "",
        "nodeCode": str(event.get("nodeCode") or event.get("node_code") or event.get("source") or "")[:64],
        "occurredAt": str(event.get("timestamp") or event.get("occurredAt") or event.get("occurred_at") or ""),
    }


def fuse_distributed_events(events, salt="", max_events=1000):
    """被动测量事件隐私脱敏 + 分布式融合汇聚。"""
    events = list(events or [])[: max(1, min(int(max_events or 1000), 5000))]
    masked_events = [desensitize_passive_event(item, salt=salt) for item in events if isinstance(item, dict)]
    groups = OrderedDict()
    for item in masked_events:
        key = (item["domainHash"], item["domainSuffix"], item["queryType"], item["rcode"], item["alertType"], item["serverIpHash"])
        bucket = groups.get(key)
        if bucket is None:
            bucket = {
                "domainHash": item["domainHash"],
                "domainSuffix": item["domainSuffix"],
                "queryType": item["queryType"],
                "rcode": item["rcode"],
                "alertType": item["alertType"],
                "serverIpHash": item["serverIpHash"],
                "count": 0,
                "uniqueClientIpCount": 0,
                "clientIpHashes": set(),
                "nodes": set(),
                "firstSeen": item["occurredAt"],
                "lastSeen": item["occurredAt"],
            }
            groups[key] = bucket
        bucket["count"] += 1
        if item["clientIpHash"]:
            bucket["clientIpHashes"].add(item["clientIpHash"])
        if item["nodeCode"]:
            bucket["nodes"].add(item["nodeCode"])
        if item["occurredAt"]:
            if not bucket["firstSeen"] or item["occurredAt"] < bucket["firstSeen"]:
                bucket["firstSeen"] = item["occurredAt"]
            if not bucket["lastSeen"] or item["occurredAt"] > bucket["lastSeen"]:
                bucket["lastSeen"] = item["occurredAt"]
    fused = []
    for bucket in groups.values():
        node_count = len(bucket["nodes"])
        unique_clients = len(bucket["clientIpHashes"])
        confidence = round(min(1.0, (bucket["count"] / 10.0) * 0.5 + (min(node_count, 3) / 3.0) * 0.5), 4)
        fused.append(
            {
                "domainHash": bucket["domainHash"],
                "domainSuffix": bucket["domainSuffix"],
                "queryType": bucket["queryType"],
                "rcode": bucket["rcode"],
                "alertType": bucket["alertType"],
                "serverIpHash": bucket["serverIpHash"],
                "count": bucket["count"],
                "uniqueClientIpCount": unique_clients,
                "nodes": sorted(bucket["nodes"]),
                "nodeCount": node_count,
                "confidence": confidence,
                "firstSeen": bucket["firstSeen"],
                "lastSeen": bucket["lastSeen"],
            }
        )
    fused.sort(key=lambda item: (item["count"], item["nodeCount"]), reverse=True)
    return {
        "rawEventCount": len(events),
        "acceptedEventCount": len(masked_events),
        "fusedCount": len(fused),
        "privacy": {
            "desensitized": True,
            "algorithm": "sha256_prefix16_with_shared_salt",
            "fields": ["clientIp", "serverIp", "domain"],
        },
        "items": fused[:500],
    }


def build_passive_measurement_report(filters=None):
    """汇总被动测量报告数据（数据库不可用时返回 unavailable，不阻断主报告）。"""
    filters = dict(filters or {})
    filters.setdefault("window", "24h")
    filters.setdefault("page", 1)
    filters.setdefault("size", 20)
    try:
        from netprobe.selectors.passive_alerts import build_passive_alerts_overview

        overview = build_passive_alerts_overview(filters)
    except Exception as exc:  # noqa: BLE001
        return {
            "available": False,
            "message": "被动测量数据暂不可用: %s" % str(exc)[:180],
            "summary": {},
            "alertTypes": [],
            "topDomains": [],
            "topServerIps": [],
            "privacyNote": "被动测量融合入口支持 IP/域名哈希脱敏后跨节点汇聚。",
        }
    available = bool(overview.get("available", True))
    message = overview.get("message") or ""
    return {
        "available": available,
        "message": message,
        "filters": overview.get("filters") or {},
        "summary": overview.get("summary") or {},
        "alertTypes": (overview.get("options") or {}).get("alertTypes") or [],
        "topDomains": ((overview.get("rankings") or {}).get("topDomains") or [])[:10],
        "topServerIps": ((overview.get("rankings") or {}).get("topServerIps") or [])[:10],
        "privacyNote": "对外报告仅展示聚合统计，不输出客户端原始 IP；融合接口采用共享盐值哈希脱敏。",
    }

