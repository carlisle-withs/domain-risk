# -*- coding: utf-8 -*-
"""DNS 风险判定规则模块（由 services.py 拆分而来）。

本模块只承载“风险判定”相关职责：
- 风险常量目录（风险顺序/严重级别/置信分层/方法目录/默认解析器池）
- 置信分层与方法标签辅助函数
- 证据构建：记录指纹与缺失判定、NS/IP 失配判定、解析路径证据、延迟分布证据、路由路径证据
- 快照判定入口 evaluate_snapshot
- 跨解析器分歧判定 evaluate_resolver_divergence 及其辅助函数

dnsrisk.services 仍然按原名再导出这里的全部符号，
因此 `from dnsrisk.services import evaluate_snapshot` 等既有调用点与测试无需改动。
"""
import json
import os
import statistics
import sys
from functools import lru_cache
from datetime import timedelta
from collections import OrderedDict, defaultdict

import tldextract

# 离线后缀表：避免在热路径上访问公网拉取 PSL（容器内网络受限时会阻塞/超时）
TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())
from django.conf import settings
from django.db import IntegrityError
from django.utils import timezone

from dnsrisk.egress import get_dnsrisk_egress_version
from dnsrisk.models import (
    DnsBatchScanResult,
    DnsObservationMethodEvidence,
    DnsRiskVerdictLatest,
    DnsTrustDomain,
    DnsTrustDelegationBaseline,
    DnsTrustRecordBaseline,
    DnsTrustTldBaseline,
    DnsTrustRegistrationBaseline,
)

RISK_ORDER = [
    "unreach",
    "no_service",
    "tld_deleted",
    "tld_tampered",
    "refused",
    "empty_answer",
    "record_deletion",
    "missing_record",
    "record_value_drift",
    "resolution_path_anomaly",
    "latency_distribution_anomaly",
    "route_path_anomaly",
    "ns_ip_hijack",
    "ns_name_hijack",
    "domain_answer_hijack",
    "resolver_divergence",
    "wildcard_poisoning",
    "dns_rebind",
    "axfr_exposed",
]


RISK_SEVERITY = {
    "unreach": "high",
    "no_service": "high",
    "tld_deleted": "high",
    "tld_tampered": "high",
    "refused": "high",
    "empty_answer": "medium",
    "record_deletion": "medium",
    "missing_record": "medium",
    "record_value_drift": "medium",
    "resolution_path_anomaly": "high",
    "latency_distribution_anomaly": "medium",
    "route_path_anomaly": "medium",
    "ns_ip_hijack": "medium",
    "ns_name_hijack": "medium",
    "domain_answer_hijack": "medium",
    "resolver_divergence": "medium",
    "wildcard_poisoning": "high",
    "dns_rebind": "critical",
    "axfr_exposed": "high",
}

HIGH_CONFIDENCE_RISKS = {
    "unreach",
    "no_service",
    "tld_deleted",
    "tld_tampered",
    "refused",
}

REVIEW_REQUIRED_RISKS = {
    "empty_answer",
    "record_deletion",
    "missing_record",
    "record_value_drift",
    "resolution_path_anomaly",
    "latency_distribution_anomaly",
    "route_path_anomaly",
    "ns_ip_hijack",
    "ns_name_hijack",
    "domain_answer_hijack",
    "resolver_divergence",
}


# 本期对外口径：三类总风险 / 七类核心场景
CORE_RISK_GROUPS = [
    {
        "code": "root_isolation_blinding",
        "label": "根服务孤立/致盲风险",
        "shortLabel": "孤立/致盲风险",
        "riskTypes": ["unreach", "no_service"],
    },
    {
        "code": "tld_disappearance",
        "label": "顶级域被删除风险",
        "shortLabel": "消失风险",
        "riskTypes": ["tld_deleted", "tld_tampered"],
    },
    {
        "code": "important_domain_hijack",
        "label": "重要域名劫持风险",
        "shortLabel": "劫持风险",
        "riskTypes": ["ns_name_hijack", "ns_ip_hijack", "domain_answer_hijack"],
    },
]

CORE_BATCH_RISKS = [risk for group in CORE_RISK_GROUPS for risk in group["riskTypes"]]

# 公开批量扫描/对外返回只保留 7 类核心风险
STABLE_BATCH_RISKS = list(CORE_BATCH_RISKS)

UNSUPPORTED_PUBLIC_RISKS = [
    "missing_record",
    "record_value_drift",
    "resolution_path_anomaly",
    "latency_distribution_anomaly",
    "route_path_anomaly",
    "resolver_divergence",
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


OWNERSHIP_METHOD_CATALOG = [
    {
        "code": "root_tld_delegation_validation",
        "label": "根区顶级域委派校验",
        "description": "向多台根服务器查询顶级域 NS/Glue 委派，基于根区 TLD 基线识别顶级域被删除或篡改。",
        "riskTypes": ["tld_deleted", "tld_tampered"],
    },
    {
        "code": "availability_baseline_validation",
        "label": "服务可达性与记录基线校验",
        "description": "通过根服务器/TLD 服务器可达性、RCODE 和主记录基线比对发现停服与记录异常。",
        "riskTypes": ["unreach", "no_service", "refused", "empty_answer", "record_deletion", "missing_record", "record_value_drift"],
    },
    {
        "code": "authority_answer_integrity",
        "label": "权威应答内容校验",
        "description": "对比权威链路实际应答内容与主记录基线，识别重要域名 A/AAAA/CNAME 等关键应答被篡改。",
        "riskTypes": ["domain_answer_hijack"],
    },
    {
        "code": "registration_information_validation",
        "label": "注册信息核查",
        "description": "核查域名注册商、域名状态、注册 NS 等注册信息是否与基线一致。",
        "riskTypes": ["domain_answer_hijack"],
    },
    {
        "code": "reverse_dns_validation",
        "label": "反向解析验证",
        "description": "对目标解析 IP 执行 PTR 反查及正向回查，验证反向解析一致性。",
        "riskTypes": ["domain_answer_hijack", "ns_ip_hijack"],
    },
    {
        "code": "multi_probe_consensus",
        "label": "多探测点交互验证",
        "description": "汇总多个探针节点对同一目标的解析结果，识别跨节点一致/冲突结果作为证据。",
        "riskTypes": ["unreach", "no_service", "tld_deleted", "tld_tampered", "ns_name_hijack", "ns_ip_hijack", "domain_answer_hijack"],
    },
    {
        "code": "ttl_path_hijack_detection",
        "label": "TTL 定制路径劫持检测",
        "description": "基于定制 TTL 请求包二分探测法检测解析路径劫持节点。",
        "riskTypes": ["domain_answer_hijack", "ns_ip_hijack"],
    },
    {
        "code": "edns_error_reporting_validation",
        "label": "EDNS 扩展错误解析",
        "description": "解析 RFC 8914 EDNS0 扩展错误与 RFC 9567 Report-Channel 选项作为风险证据。",
        "riskTypes": ["domain_answer_hijack"],
    },
    {
        "code": "root_mirror_identification",
        "label": "根镜像识别与定位",
        "description": "通过 EDNS NSID 识别根服务器镜像标识并聚类定位。",
        "riskTypes": ["unreach", "no_service"],
    },
    {
        "code": "dns_service_quality_evaluation",
        "label": "解析服务质量与高可用评估",
        "description": "基于解析成功率、延迟和错误分布评估 DNS 解析服务质量和高可用性。",
        "riskTypes": ["unreach", "no_service", "domain_answer_hijack"],
    },
    {
        "code": "dns_traffic_anomaly_detection",
        "label": "DNS 流量统计异常检测",
        "description": "基于历史统计分布识别 DNS 查询延迟、错误率和记录变化的统计异常。",
        "riskTypes": ["domain_answer_hijack", "ns_name_hijack", "ns_ip_hijack"],
    },
    {
        "code": "passive_measurement_fusion",
        "label": "被动测量脱敏与融合",
        "description": "对被动测量事件做隐私脱敏和分布式特征融合汇聚。",
        "riskTypes": ["unreach", "no_service", "tld_deleted", "tld_tampered", "domain_answer_hijack"],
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
    allowed = set(STABLE_BATCH_RISKS)
    catalog = []
    for item in OWNERSHIP_METHOD_CATALOG:
        risk_types = [risk_type for risk_type in item["riskTypes"] if risk_type in allowed]
        if not risk_types:
            continue
        entry = dict(item)
        entry["riskTypes"] = risk_types
        catalog.append(entry)
    return catalog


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


def _default_resolver_pool():
    configured = getattr(settings, "DNSRISK_DEFAULT_RESOLVER_POOL", None)
    if configured:
        return [str(item).strip() for item in configured if str(item).strip()]
    return list(DEFAULT_MONITOR_RESOLVER_POOL)


def normalize_resolver_pool(primary_resolver, resolver_pool=None):
    """归一化解析器池：主解析器在前，去重后最多保留 5 个。

    空池（None、[] 或全是空白）等价于“用默认池”。扫描任务 API、监测 profile、情报扫描
    三个入口因此行为一致，跨解析器分歧复核不会因为调用方传了空列表而被静默跳过。
    需要显式关闭跨解析器复核时，传入只含主解析器自身的池（归一化后不足 2 个，
    evaluate_resolver_divergence 会跳过），或从 allowed_risks 里去掉 resolver_divergence。
    """
    values = []
    seen = set()
    pool = [str(item or "").strip() for item in (resolver_pool or [])]
    pool = [item for item in pool if item]
    if not pool:
        pool = _default_resolver_pool()
    for resolver in [primary_resolver] + pool:
        current = str(resolver or "").strip()
        if not current or current in seen:
            continue
        seen.add(current)
        values.append(current)
    return values[:5]


def normalize_name(value):
    return str(value or "").strip().rstrip(".").lower()


def infer_zone_domain(fqdn, fallback=""):
    value = normalize_name(fqdn)
    if not value:
        value = normalize_name(fallback)
    if not value:
        return ""
    extracted = TLD_EXTRACTOR(value)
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


def _normalize_answer_record_value(rrtype, value):
    record_type = str(rrtype or "").upper().strip()
    text = str(value or "").strip()
    if not text:
        return ""
    if record_type in {"A", "AAAA"}:
        return text.lower()
    if record_type in {"NS", "CNAME", "PTR"}:
        return normalize_name(text)
    if record_type == "SOA":
        parts = text.split()
        if parts:
            return " ".join([normalize_name(parts[0])] + [item.lower() for item in parts[1:]])
        return text.lower()
    if record_type == "MX":
        parts = text.split()
        if len(parts) >= 2:
            return "%s %s" % (parts[0], normalize_name(parts[-1]))
        return text.lower()
    if record_type == "TXT":
        return text
    return " ".join(text.split())


def _answer_record_value_sets(records, fqdn, required_only=False):
    grouped = defaultdict(set)
    normalized_fqdn = normalize_name(fqdn)
    for item in records:
        if str(getattr(item, "section", "") or "") != DnsTrustRecordBaseline.SECTION_ANSWER:
            continue
        if normalize_name(getattr(item, "rrname", "")) != normalized_fqdn:
            continue
        if required_only and getattr(item, "is_required", True) is False:
            continue
        rrtype = str(getattr(item, "rrtype", "") or "").upper().strip()
        if not rrtype:
            continue
        value = _normalize_answer_record_value(rrtype, getattr(item, "rrvalue", ""))
        if value:
            grouped[rrtype].add(value)
    return grouped


def _evaluate_record_presence_and_drift(host_records, observed_records, fqdn):
    expected_by_type = _answer_record_value_sets(host_records, fqdn, required_only=True)
    observed_by_type = _answer_record_value_sets(observed_records, fqdn)
    missing_types = []
    drifts = {}
    for rrtype, expected_values in expected_by_type.items():
        observed_values = observed_by_type.get(rrtype) or set()
        if not observed_values:
            missing_types.append(
                {
                    "rrtype": rrtype,
                    "expected": sorted(expected_values),
                }
            )
            continue
        if expected_values != observed_values:
            drifts[rrtype] = {
                "baseline": sorted(expected_values),
                "observed": sorted(observed_values),
                "added": sorted(observed_values - expected_values),
                "removed": sorted(expected_values - observed_values),
            }
    missing_evidence = {
        "fqdn": fqdn,
        "baselineTypes": sorted(expected_by_type.keys()),
        "observedTypes": sorted(observed_by_type.keys()),
        "missingTypes": missing_types,
    }
    drift_evidence = {
        "fqdn": fqdn,
        "baselineTypes": sorted(expected_by_type.keys()),
        "observedTypes": sorted(observed_by_type.keys()),
        "valueDrifts": drifts,
    }
    missing_hit = bool(missing_types)
    drift_hit = bool(drifts)
    if missing_hit:
        missing_summary = "需复核异常：基线 required 主记录类型缺失（%s）" % ",".join(
            item["rrtype"] for item in missing_types[:4]
        )
    else:
        missing_summary = "未发现基线主记录类型缺失"
    if drift_hit:
        drift_summary = "需复核异常：主记录值与基线存在差异（%s）" % ",".join(sorted(drifts.keys())[:4])
    else:
        drift_summary = "未发现主记录值相对基线漂移"
    return (
        missing_hit,
        missing_evidence,
        missing_summary,
        drift_hit,
        drift_evidence,
        drift_summary,
    )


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


_NS_PROVIDER_ALIAS_GROUPS = (
    ("dnspod", ("dnspod.net", "dnspod.com", "dnsv2.com", "dnsv4.com", "dnsv6.com")),
    ("alidns", ("alidns.com", "alidns.cn", "alibabadns.com", "hichina.com")),
)
_NS_PROVIDER_ZONE_CANONICAL = {
    zone: provider for provider, zones in _NS_PROVIDER_ALIAS_GROUPS for zone in zones
}


def _ns_provider_zones(names):
    # NS 主机名所属的注册域，如 a1.share-dns.com -> share-dns.com，用于判断是否同一批 NS 服务商
    zones = set()
    for name in names:
        zones.add(infer_zone_domain(name) or normalize_name(name))
    return zones


def _canonical_ns_provider(zone):
    return _NS_PROVIDER_ZONE_CANONICAL.get(zone, zone)


def _ns_provider_tokens(names):
    return {_canonical_ns_provider(zone) for zone in _ns_provider_zones(names) if zone}


def _ns_provider_families_overlap(first_names, second_names):
    first_tokens = _ns_provider_tokens(first_names)
    second_tokens = _ns_provider_tokens(second_names)
    return bool(first_tokens & second_tokens)


def _ns_sets_materially_differ(baseline_ns, terminal_ns, zone_domain=""):
    # 权威自报的 NS 与基线不完全相等很常见：子集、第三方服务商按套餐/节点分配的主机名不同（a1/a12）。
    # 有交集不算；没有交集时，只要还落在同一家 NS 服务商（注册域有重合或已知别名，如 dnspod.net/dnsv2.com）也不算。
    # 域名自己的 NS 主机（与域名同注册域）改名不在此列：那是域名所有者才会做的改动，照常报出
    if set(baseline_ns) & set(terminal_ns):
        return False
    baseline_zones = _ns_provider_zones(baseline_ns)
    terminal_zones = _ns_provider_zones(terminal_ns)
    asset_zone = infer_zone_domain(zone_domain)
    if asset_zone and asset_zone in baseline_zones | terminal_zones:
        return True
    if _ns_provider_families_overlap(baseline_ns, terminal_ns):
        return False
    return baseline_zones.isdisjoint(terminal_zones)



def _snapshot_primary_failed(snapshot):
    """判断本次主查询是否失败（用于根因归因，不等同于最终风险结论）。"""
    if str(getattr(snapshot, "status", "") or "").lower() == "failed":
        return True
    if str(getattr(snapshot, "error_kind", "") or "").strip():
        return True
    rcode = str(getattr(snapshot, "rcode", "") or "").upper().strip()
    return bool(rcode and rcode != "NOERROR")


def _trace_hop_failure_kind(hop):
    kind = str(hop.get("errorKind") or "").strip().lower()
    rcode = str(hop.get("rcode") or "").strip().upper()
    if kind in {"timeout", "timeouterror", "timedout"} or rcode == "TIMEOUT":
        return "timeout"
    if kind == "servfail" or rcode == "SERVFAIL":
        return "servfail"
    if kind == "connection_refused":
        return "connection_refused"
    if kind == "refused" or rcode == "REFUSED":
        return "refused"
    if kind:
        return kind
    if rcode in {"DNSERROR", "AXFRERROR"}:
        return "dns_error"
    return ""


def _build_root_layer_evidence(snapshot):
    """优先使用独立根服务探测，其次回退到解析路径 trace 的 Root 跳。"""
    flags = (snapshot.flags or {}) if snapshot else {}
    root_probe = flags.get("rootServiceProbe") if isinstance(flags, dict) else None
    if isinstance(root_probe, dict) and root_probe.get("available"):
        outcomes = [item for item in (root_probe.get("outcomes") or []) if isinstance(item, dict)]
        failures = [
            {
                "server": item.get("server") or "",
                "failureKind": item.get("errorKind") or "",
                "rcode": item.get("rcode") or "",
                "errorKind": item.get("errorKind") or "",
            }
            for item in outcomes
            if not item.get("success")
        ]
        success_servers = [item.get("server") or "" for item in outcomes if item.get("success")]
        failure_mode = str(root_probe.get("failureMode") or "")
        evaluable = bool(root_probe.get("evaluable"))
        evidence = {
            "available": True,
            "evaluable": evaluable,
            "source": "rootServiceProbe",
            "reason": str(root_probe.get("reason") or ("insufficient_root_servers" if not evaluable else "")),
            "rootHopCount": len(outcomes),
            "rootServerCount": int(root_probe.get("serverCount") or len({item.get("server") for item in outcomes if item.get("server")})),
            "rootSuccessCount": int(root_probe.get("successCount") or len(success_servers)),
            "rootFailureCount": int(root_probe.get("failureCount") or len(failures)),
            "allRootServersFailed": bool(root_probe.get("allFailed")),
            "failureMode": failure_mode,
            "successServers": success_servers,
            "failures": failures,
        }
        if not evaluable:
            return evidence, False, False
        if not evidence["allRootServersFailed"] or evidence["rootSuccessCount"] > 0:
            return evidence, False, False
        return evidence, failure_mode == "timeout", failure_mode == "service_error"

    trace = flags.get("resolutionTrace") if isinstance(flags, dict) else None
    evidence = {
        "available": False,
        "evaluable": False,
        "reason": "missing_root_trace",
        "rootHopCount": 0,
        "rootServerCount": 0,
        "rootSuccessCount": 0,
        "rootFailureCount": 0,
        "allRootServersFailed": False,
        "failureMode": "",
        "successServers": [],
        "failures": [],
        "source": "resolutionTrace",
    }
    if not isinstance(trace, dict):
        return evidence, False, False
    root_hops = [hop for hop in _trace_hops(trace) if str(hop.get("role") or "") == "root"]
    if not root_hops:
        evidence["reason"] = "missing_root_hop"
        return evidence, False, False

    successes = []
    failures = []
    for hop in root_hops:
        server = str(hop.get("server") or "")
        if _trace_hop_failed(hop):
            failures.append(
                {
                    "server": server,
                    "failureKind": _trace_hop_failure_kind(hop),
                    "rcode": str(hop.get("rcode") or ""),
                    "errorKind": str(hop.get("errorKind") or ""),
                }
            )
        else:
            successes.append(server)

    root_servers = sorted({str(hop.get("server") or "") for hop in root_hops if str(hop.get("server") or "")})
    evidence.update(
        {
            "available": True,
            "rootHopCount": len(root_hops),
            "rootServerCount": len(root_servers),
            "rootSuccessCount": len(successes),
            "rootFailureCount": len(failures),
            "successServers": successes,
            "failures": failures,
        }
    )
    if successes:
        # 有根服务器正常应答，根服务层未被孤立/致盲
        evidence["evaluable"] = True
        evidence["reason"] = ""
        return evidence, False, False

    evidence["allRootServersFailed"] = True
    failure_types = {item["failureKind"] for item in failures if item["failureKind"]}
    if "timeout" in failure_types:
        mode = "timeout"
    elif failure_types and failure_types.issubset({"servfail", "connection_refused", "refused"}):
        mode = "service_error"
    else:
        mode = "unknown"
    evidence["failureMode"] = mode

    if len(root_servers) < 2:
        evidence["reason"] = "insufficient_root_servers"
        return evidence, False, False
    evidence["evaluable"] = True
    evidence["reason"] = ""
    root_unreachable = mode == "timeout"
    root_no_service = mode == "service_error"
    return evidence, root_unreachable, root_no_service



def _tld_hop_mode(hop):
    rcode = str(hop.get("rcode") or "").strip().upper()
    error_kind = str(hop.get("errorKind") or "").strip().lower()
    if _trace_hop_failed(hop):
        if rcode == "NXDOMAIN":
            return "nxdomain"
        if rcode == "REFUSED" or error_kind == "refused":
            return "refused"
        return _trace_hop_failure_kind(hop) or "error"
    has_referral = bool(hop.get("ns") or hop.get("answerNs") or hop.get("glueIps"))
    return "delegation_ok" if has_referral else "empty_referral"


def _build_tld_layer_evidence(snapshot):
    """从 TLD 跳 trace 判断异常是否发生在顶级域层。"""
    trace = (snapshot.flags or {}).get("resolutionTrace") if snapshot else None
    evidence = {
        "available": False,
        "evaluable": False,
        "reason": "missing_tld_trace",
        "tldHopCount": 0,
        "tldServerCount": 0,
        "tldSuccessCount": 0,
        "tldFailureCount": 0,
        "mode": "",
        "referralPresent": False,
        "delegationNs": [],
        "glueIps": [],
        "failures": [],
    }
    if not isinstance(trace, dict):
        return evidence
    tld_hops = [hop for hop in _trace_hops(trace) if str(hop.get("role") or "") == "tld"]
    if not tld_hops:
        evidence["reason"] = "missing_tld_hop"
        return evidence

    successes = []
    failures = []
    delegation_ns = set()
    glue_ips = set()
    for hop in tld_hops:
        server = str(hop.get("server") or "")
        mode = _tld_hop_mode(hop)
        if _trace_hop_failed(hop):
            failures.append(
                {
                    "server": server,
                    "mode": mode,
                    "rcode": str(hop.get("rcode") or ""),
                    "errorKind": str(hop.get("errorKind") or ""),
                }
            )
        else:
            successes.append({"server": server, "mode": mode})
            for name in hop.get("ns") or hop.get("answerNs") or []:
                normalized = normalize_name(name)
                if normalized:
                    delegation_ns.add(normalized)
            for ip in hop.get("glueIps") or []:
                current = str(ip or "").strip()
                if current:
                    glue_ips.add(current)

    tld_servers = sorted({str(hop.get("server") or "") for hop in tld_hops if str(hop.get("server") or "")})
    evidence.update(
        {
            "available": True,
            "tldHopCount": len(tld_hops),
            "tldServerCount": len(tld_servers),
            "tldSuccessCount": len(successes),
            "tldFailureCount": len(failures),
            "delegationNs": sorted(delegation_ns),
            "glueIps": sorted(glue_ips),
            "failures": failures,
        }
    )
    if successes:
        success_modes = {item["mode"] for item in successes}
        evidence["evaluable"] = True
        evidence["reason"] = ""
        if "delegation_ok" in success_modes:
            evidence["mode"] = "delegation_ok"
            evidence["referralPresent"] = True
        else:
            evidence["mode"] = "empty_referral"
        return evidence

    failure_modes = {item["mode"] for item in failures if item["mode"]}
    if failure_modes == {"nxdomain"}:
        mode = "nxdomain"
    elif failure_modes == {"refused"}:
        mode = "refused"
    elif len(failure_modes) == 1:
        mode = next(iter(failure_modes))
    else:
        mode = "mixed"
    evidence["mode"] = mode
    if len(tld_servers) < 2:
        evidence["reason"] = "insufficient_tld_servers"
        return evidence
    evidence["evaluable"] = True
    evidence["reason"] = ""
    return evidence



def _result_confirmation_state(snapshot, mode):
    """多解析器复核 TLD 层结果：agree / conflict / unknown。"""
    data = ((snapshot.flags or {}) if snapshot else {}).get("resultConfirmation")
    evidence = {"available": False, "mode": mode, "state": "unknown", "outcomes": []}
    if not isinstance(data, dict) or not data.get("attempted"):
        return evidence
    outcomes = [item for item in (data.get("outcomes") or []) if isinstance(item, dict)]
    if not outcomes:
        return evidence
    evidence["available"] = True
    evidence["outcomes"] = outcomes
    states = []
    for item in outcomes:
        rcode = str(item.get("rcode") or "").upper()
        success = bool(item.get("success"))
        answer_count = int(item.get("answer_count") or 0)
        if mode == "nxdomain":
            if rcode == "NXDOMAIN":
                states.append("agree")
            elif success or (rcode == "NOERROR" and answer_count > 0) or (rcode == "NOERROR" and answer_count == 0):
                states.append("conflict")
            else:
                states.append("unknown")
        elif mode == "empty_referral":
            if rcode == "NOERROR" and answer_count == 0 and not success:
                states.append("agree")
            elif success or answer_count > 0 or rcode == "NXDOMAIN":
                states.append("conflict")
            else:
                states.append("unknown")
        elif mode == "refused":
            if rcode == "REFUSED":
                states.append("agree")
            elif success or answer_count > 0 or rcode in {"NXDOMAIN", "NOERROR"}:
                states.append("conflict")
            else:
                states.append("unknown")
    if "conflict" in states:
        evidence["state"] = "conflict"
    elif "agree" in states:
        evidence["state"] = "agree"
    return evidence


def _baseline_delegation_chain_map(records):
    """从基线记录中还原各委派层级（zone）的 NS 与 Glue 集合。"""
    ns_by_zone = defaultdict(set)
    glue_by_ns = defaultdict(set)
    for record in records or []:
        rrtype = str(getattr(record, "rrtype", "") or "").upper()
        rrname = normalize_name(getattr(record, "rrname", "") or "")
        if not rrname:
            continue
        value = str(getattr(record, "rrvalue", "") or "").strip()
        if not value:
            continue
        if rrtype == "NS":
            normalized_ns = normalize_name(value)
            if normalized_ns:
                ns_by_zone[rrname].add(normalized_ns)
        elif rrtype in {"A", "AAAA"}:
            glue_by_ns[rrname].add(value)
    glue_by_zone = defaultdict(set)
    for zone, ns_names in ns_by_zone.items():
        for ns_name in ns_names:
            glue_by_zone[zone].update(glue_by_ns.get(ns_name, set()))
    return ns_by_zone, glue_by_zone


def _historical_ns_variation(host, snapshot, zone_domain):
    """读取近 30 天同一主机的正常扫描结果，作为允许的 NS/Glue 历史变化。"""
    evidence = {"available": False, "snapshotCount": 0, "nsNames": [], "glueIps": [], "nodes": []}
    try:
        queryset = (
            DnsBatchScanResult.objects.filter(
                host=host,
                status=DnsBatchScanResult.STATUS_NORMAL,
                snapshot__isnull=False,
                create_time__gte=timezone.now() - timedelta(days=30),
            )
            .exclude(snapshot_id=getattr(snapshot, "id", None))
            .select_related("snapshot")
            .order_by("-create_time")[:5]
        )
        rows = list(queryset)
        if not rows:
            return evidence
        ns_names = set()
        glue_ips = set()
        nodes = set()
        for row in rows:
            current_snapshot = row.snapshot
            if not current_snapshot:
                continue
            if current_snapshot.node_code:
                nodes.add(current_snapshot.node_code)
            elif current_snapshot.region_code:
                nodes.add(current_snapshot.region_code)
            records = list(current_snapshot.records.all())
            names = {
                normalize_name(value)
                for value in values_from_records(records, rrtype="NS", rrname=zone_domain)
                if normalize_name(value)
            }
            ns_names |= names
            for record in records:
                if record.rrtype.upper() not in {"A", "AAAA"}:
                    continue
                if normalize_name(record.rrname) in names:
                    current = str(record.rrvalue or "").strip()
                    if current:
                        glue_ips.add(current)
        evidence.update(
            {
                "available": bool(ns_names or glue_ips),
                "snapshotCount": len(rows),
                "nsNames": sorted(ns_names),
                "glueIps": sorted(glue_ips),
                "nodes": sorted(nodes),
            }
        )
    except Exception:
        return evidence
    return evidence


def _build_ns_layer_evidence(
    snapshot,
    resolution_path_evidence,
    tld_layer_evidence,
    baseline_ns_names,
    baseline_glue_ips,
    delegation_baseline_ns,
    delegation_baseline_glue,
):
    """汇总权威链路的 NS/Glue 观测，用于重要域名劫持的层级归因。"""
    trace = (snapshot.flags or {}).get("resolutionTrace") if snapshot else None
    evidence = {
        "available": isinstance(trace, dict),
        "reason": "" if isinstance(trace, dict) else "missing_ns_trace",
        "traceTerminalNs": [],
        "traceTerminalIps": [],
        "tldDelegationNs": [],
        "tldDelegationGlueIps": [],
        "authorityAnswerIps": [],
        "baselineNs": sorted(_normalize_dns_value_set(baseline_ns_names)),
        "baselineGlueIps": sorted(_normalize_ip_value_set(baseline_glue_ips)),
        "delegationBaselineNs": sorted(_normalize_dns_value_set(delegation_baseline_ns)),
        "delegationBaselineGlueIps": sorted(_normalize_ip_value_set(delegation_baseline_glue)),
    }
    if not isinstance(trace, dict):
        return evidence
    fact_sources = resolution_path_evidence.get("factSources") if isinstance(resolution_path_evidence, dict) else {}
    authority_fact = fact_sources.get("authority") if isinstance(fact_sources, dict) else {}
    evidence.update(
        {
            "traceTerminalNs": sorted(_normalize_dns_value_set(_trace_terminal_ns(trace))),
            "traceTerminalIps": sorted(_normalize_ip_value_set(trace.get("terminalIps") or [])),
            "tldDelegationNs": sorted(_normalize_dns_value_set(tld_layer_evidence.get("delegationNs") or [])),
            "tldDelegationGlueIps": sorted(_normalize_ip_value_set(tld_layer_evidence.get("glueIps") or [])),
            "authorityAnswerIps": sorted(
                _normalize_ip_value_set((authority_fact or {}).get("answerIps") or [])
            ),
        }
    )
    return evidence


def _failure_confirmation_allows_alert(confirmation):
    if not isinstance(confirmation, dict):
        # 旧快照/手工构造快照没有复核字段：保持兼容行为
        return True
    if not confirmation.get("attempted"):
        return True
    return bool(confirmation.get("allFailed"))


def _build_resolution_path_evidence(
    snapshot,
    zone_domain,
    baseline_ns_names,
    baseline_ns_glue,
    delegation_ns_names=None,
    delegation_ns_glue=None,
    strict_external_delegation=False,
    resolver_view=None,
):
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
    external_delegation_ns = sorted(_normalize_dns_value_set(delegation_ns_names))
    external_delegation_ips = sorted(_normalize_ip_value_set(delegation_ns_glue))
    delegation_baseline_available = bool(external_delegation_ns or external_delegation_ips)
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

    baseline_chain = (
        ["Root", "%s TLD" % (zone_domain.split(".")[-1] if zone_domain else "TLD")]
        + baseline_ns
        + baseline_ips
    )
    if delegation_baseline_available:
        baseline_chain += ["Delegation"] + external_delegation_ns + external_delegation_ips
    authority_answer_ips = []
    authority_ns = []
    authority_aa = False
    for hop in trace.get("hops") or []:
        if str(hop.get("role") or "") != "auth" or _trace_hop_failed(hop):
            continue
        flags_dict = hop.get("flags") if isinstance(hop.get("flags"), dict) else {}
        authority_aa = bool(flags_dict.get("aa"))
        if hop.get("answerNs"):
            authority_ns = sorted(_normalize_dns_value_set(hop.get("answerNs")))
        elif hop.get("ns"):
            authority_ns = sorted(_normalize_dns_value_set(hop.get("ns")))
        for line in hop.get("answer") or []:
            parsed = parse_rr_line(line)
            if not parsed:
                continue
            if str(parsed.get("rrtype") or "").upper() in {"A", "AAAA"}:
                authority_answer_ips.append(str(parsed.get("rrvalue") or "").strip())
    observed_tld_ns = []
    observed_tld_glue = []
    for hop in observed_hops:
        if hop.get("role") == "tld":
            observed_tld_ns.extend(hop.get("ns") or [])
            observed_tld_glue.extend(hop.get("glueIps") or [])
    fact_sources = {
        "registry": {
            "observedNs": sorted(_normalize_dns_value_set(observed_tld_ns)),
            "observedGlueIps": sorted(_normalize_ip_value_set(observed_tld_glue)),
            "baselineNs": external_delegation_ns,
            "baselineGlueIps": external_delegation_ips,
        },
        "resolver": resolver_view or {},
        "authority": {
            "aa": authority_aa,
            "ns": authority_ns or terminal_ns,
            "ips": terminal_ips,
            "answerIps": sorted(_normalize_ip_value_set(authority_answer_ips)),
        },
    }
    evidence.update(
        {
            "traceStatus": trace_status,
            "factSources": fact_sources,
            "baselineChain": baseline_chain,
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
    network_error_types = {"timeout", "servfail", "refused", "connection_refused", "timeouterror", "dns_error"}
    network_errors_only = bool(errors) and all(str(error.get("type") or "").lower() in network_error_types for error in errors)
    auth_hops = [hop for hop in _trace_hops(trace) if str(hop.get("role") or "") == "auth"]
    auth_all_failed = bool(auth_hops) and all(_trace_hop_failed(hop) for hop in auth_hops)
    trace_insufficient = not terminal_ips and (
        trace_status in {"failed", "error"} or network_errors_only or auth_all_failed
    )
    if trace_insufficient:
        # 只有网络超时/连接失败、没有拿到任何权威终端 IP：属于探测环境不可达，不能判解析路径异常
        evidence["traceInsufficient"] = True
    else:
        if trace_status in {"failed", "error"}:
            reasons.append("critical_path_failed")
        recovered_hops = _trace_recovered_hop_indexes(trace)
        for error in errors:
            if error.get("hop") in recovered_hops:
                continue
            error_type = str(error.get("type") or "").lower()
            error_role = str(error.get("role") or "")
            if error_type in network_error_types:
                reasons.append("%s_%s" % (error_role or "path", error_type))

        if strict_external_delegation and not delegation_baseline_available:
            # 已启用出口版本且是生产主机，但没有采集到上级委派基线：不拿旧的启发式服务商容忍来猜，直接标记证据不足
            evidence["delegationBaselineInsufficient"] = True
        elif delegation_baseline_available:
            # 严格模式：终端 NS 必须匹配递归基线或上级委派基线之一；终端 IP 必须落在
            # 递归 NS glue 或上级委派 NS/glue 的并集内，不再使用宽泛的服务商别名豁免。
            apex_ns_mismatch = bool(
                baseline_ns
                and terminal_ns
                and _ns_sets_materially_differ(baseline_ns, terminal_ns, zone_domain)
            )
            delegation_ns_mismatch = bool(
                external_delegation_ns
                and terminal_ns
                and _ns_sets_materially_differ(external_delegation_ns, terminal_ns, zone_domain)
            )
            if not external_delegation_ns:
                delegation_ns_mismatch = bool(terminal_ns)
            ns_mismatch = apex_ns_mismatch and delegation_ns_mismatch
            if ns_mismatch:
                reasons.append("terminal_ns_mismatch")
            allowed_ips = set(baseline_ips) | set(external_delegation_ips)
            if allowed_ips and terminal_ips and allowed_ips.isdisjoint(set(terminal_ips)):
                reasons.append("terminal_ip_mismatch")
        else:
            ns_mismatch = bool(
                baseline_ns
                and terminal_ns
                and _ns_sets_materially_differ(baseline_ns, terminal_ns, zone_domain)
            )
            if ns_mismatch:
                reasons.append("terminal_ns_mismatch")
            if baseline_ips and terminal_ips and set(baseline_ips).isdisjoint(set(terminal_ips)):
                # 兼容未采集委派基线的旧数据：第三方 DNS 商常用不同的 NS 别名/Anycast 地址集，同服务商时不算异常。
                tld_hops = [hop for hop in observed_hops if hop.get("role") == "tld"]
                delegation_ns = []
                delegation_glue = set()
                for hop in tld_hops:
                    delegation_ns.extend(hop.get("ns") or [])
                    delegation_glue.update(hop.get("glueIps") or [])
                delegation_ns = sorted(_normalize_dns_value_set(delegation_ns))
                delegation_glue = _normalize_ip_value_set(delegation_glue)
                same_provider_delegation = bool(
                    delegation_ns
                    and baseline_ns
                    and _ns_provider_families_overlap(delegation_ns, baseline_ns)
                )
                terminal_ip_from_observed_glue = bool(set(terminal_ips) & delegation_glue)
                private_terminal_ip = any(
                    classify_ip_class(ip) in {"private", "reserved"} for ip in terminal_ips
                )
                if ns_mismatch or private_terminal_ip:
                    reasons.append("terminal_ip_mismatch")
                elif terminal_ip_from_observed_glue or same_provider_delegation:
                    evidence["terminalIpObservation"] = "delegation_or_provider_glue_differs_from_recursive_baseline"
                else:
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
    history_queryset = DnsBatchScanResult.objects.filter(
        host_id=snapshot.host_id,
        status__in=[
            DnsBatchScanResult.STATUS_NORMAL,
            DnsBatchScanResult.STATUS_INSUFFICIENT_BASELINE,
        ],
        snapshot_id__isnull=False,
    )
    current_egress_version = get_dnsrisk_egress_version()
    if current_egress_version:
        history_queryset = history_queryset.filter(snapshot__egress_version=current_egress_version)
    normal_snapshot_ids = list(
        history_queryset.exclude(snapshot_id=snapshot.id)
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
        if not address or address in {"???", "*"}:
            continue
        if classify_ip_class(address) in {"private", "reserved"}:
            continue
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
    p95_threshold = None
    avg_threshold = None
    if current_p95 is not None and baseline["p95AvgMs"] is not None:
        p95_threshold = max(baseline["p95AvgMs"] * 1.8, baseline["p95AvgMs"] + max(baseline["p95StddevMs"] * 3, 50))
        if current_p95 > p95_threshold:
            reasons.append("p95_latency_regression")
    if current_avg is not None and baseline["avgAvgMs"] is not None:
        avg_threshold = max(baseline["avgAvgMs"] * 1.8, baseline["avgAvgMs"] + max(baseline["avgStddevMs"] * 3, 30))
        if current_avg > avg_threshold:
            reasons.append("avg_latency_regression")
    timeout_samples_threshold = max(2, int(metrics.get("sampleCount") or 0) // 2)
    if timeout_count >= timeout_samples_threshold:
        reasons.append("authority_latency_timeouts")
    evidence = {
        "latencyDistributionSummary": item.summary_message,
        "latencyMetrics": metrics,
        "latencyBaseline": baseline,
        "thresholds": {
            "p95RegressionThresholdMs": round(p95_threshold, 2) if p95_threshold is not None else None,
            "avgRegressionThresholdMs": round(avg_threshold, 2) if avg_threshold is not None else None,
            "timeoutCountThreshold": timeout_samples_threshold,
        },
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
    hop_threshold = None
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
        "thresholds": {
            "destinationReachedRatioThreshold": 0.67,
            "hopCountDeviationThreshold": hop_threshold,
        },
        "methodEvidenceIds": [item.id],
        "baselineStatus": "ready",
        "anomalyReasons": sorted(set(reasons)),
    }
    return bool(reasons), evidence, (
        "需复核异常：权威链路由路径偏离历史基线" if reasons else "未发现权威链路由路径异常"
    )


def create_or_update_verdict(host, snapshot, risk_type, status, summary_message, evidence):
    detected_at = timezone.now()
    defaults = {
        "snapshot": snapshot,
        "status": status,
        "severity": RISK_SEVERITY.get(risk_type, ""),
        "summary_message": summary_message[:255],
        "detected_at": detected_at,
        "rule_version": str(getattr(settings, "DNSRISK_RULE_VERSION", "") or "")[:64],
        "confidence_tier": get_risk_confidence_tier(risk_type),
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
    if isinstance(evidence, dict):
        evidence = dict(evidence)
        flags = snapshot.flags or {}
        dnssec = flags.get("dnssecValidation") if isinstance(flags, dict) else None
        if isinstance(dnssec, dict) and dnssec:
            evidence.setdefault("dnssecValidation", dnssec)
        sources = []
        root_layer = evidence.get("rootLayer")
        if isinstance(root_layer, dict) and root_layer.get("available"):
            sources.append("root_service_probe" if root_layer.get("source") == "rootServiceProbe" else "root_trace")
        tld_layer = evidence.get("tldLayer")
        if isinstance(tld_layer, dict) and tld_layer.get("available"):
            sources.append("tld_trace")
        ns_layer = evidence.get("nsLayer")
        if isinstance(ns_layer, dict) and ns_layer.get("available"):
            sources.append("ns_trace")
        root_tld_layer = evidence.get("rootTldLayer")
        if isinstance(root_tld_layer, dict) and root_tld_layer.get("available"):
            sources.append("tld_root_probe")
        if isinstance(evidence.get("failureConfirmation"), dict):
            sources.append("failure_confirmation")
        if isinstance(evidence.get("resolverConfirmation"), dict) and evidence["resolverConfirmation"].get("available"):
            sources.append("resolver_confirmation")
        if isinstance(evidence.get("historicalVariation"), dict) and evidence["historicalVariation"].get("available"):
            sources.append("historical_variation")
        if evidence.get("dnssecValidation"):
            sources.append("dnssec")
        if sources:
            evidence["supportingSources"] = sorted(set(sources))
    create_or_update_verdict(snapshot.host, snapshot, risk_type, status, summary_message, evidence)


def _root_tld_name(zone_domain):
    labels = [item for item in normalize_name(zone_domain).split(".") if item]
    return labels[-1] if labels else ""


def _build_tld_availability_evidence(tld_layer_evidence):
    """基于 trace 的 TLD 跳故障判断 TLD 服务器整体不可达/不可服务。"""
    evidence = {
        "available": False,
        "evaluable": False,
        "reason": "",
        "mode": "",
        "tldServerCount": 0,
        "tldSuccessCount": 0,
        "tldFailureCount": 0,
        "failureKinds": [],
        "failures": [],
        "servers": [],
    }
    if not isinstance(tld_layer_evidence, dict) or not tld_layer_evidence.get("available"):
        evidence["reason"] = (tld_layer_evidence or {}).get("reason") or "missing_tld_trace"
        return evidence, False, False
    failures = [item for item in (tld_layer_evidence.get("failures") or []) if isinstance(item, dict)]
    evidence.update(
        {
            "available": True,
            "tldServerCount": int(tld_layer_evidence.get("tldServerCount") or 0),
            "tldSuccessCount": int(tld_layer_evidence.get("tldSuccessCount") or 0),
            "tldFailureCount": int(tld_layer_evidence.get("tldFailureCount") or 0),
            "failures": [
                {
                    "server": str(item.get("server") or ""),
                    "mode": str(item.get("mode") or item.get("failureKind") or ""),
                    "rcode": str(item.get("rcode") or ""),
                    "errorKind": str(item.get("errorKind") or ""),
                }
                for item in failures
            ],
            "servers": sorted({str(item.get("server") or "") for item in failures if str(item.get("server") or "")}),
        }
    )
    modes = {str(item.get("mode") or "").lower() for item in evidence["failures"] if str(item.get("mode") or "")}
    evidence["failureKinds"] = sorted(modes)
    if evidence["tldSuccessCount"] > 0:
        evidence["mode"] = "reachable"
        evidence["evaluable"] = True
        evidence["reason"] = ""
        return evidence, False, False
    if len(evidence["servers"]) < 2:
        evidence["reason"] = "insufficient_tld_servers"
        return evidence, False, False
    if not failures:
        evidence["reason"] = "missing_tld_failures"
        return evidence, False, False
    service_modes = {"servfail", "connection_refused", "refused", "dns_error"}
    if modes and modes.issubset({"timeout"}):
        evidence["mode"] = "unreachable"
        evidence["evaluable"] = True
        evidence["reason"] = ""
        return evidence, True, False
    if modes and modes.issubset(service_modes):
        evidence["mode"] = "service_error"
        evidence["evaluable"] = True
        evidence["reason"] = ""
        return evidence, False, True
    evidence["mode"] = "mixed_or_service_unknown"
    evidence["evaluable"] = True
    evidence["reason"] = "mixed_tld_failure_modes"
    return evidence, False, False


def _authoritative_answer_value_sets(snapshot, fqdn):
    """从解析路径 trace 的 auth 跳提取目标域名的权威应答记录。"""
    trace = (snapshot.flags or {}).get("resolutionTrace") if snapshot else None
    normalized_fqdn = normalize_name(fqdn)
    observed = defaultdict(set)
    trace_available = isinstance(trace, dict)
    if not trace_available:
        return trace_available, {}, {}
    for hop in _trace_hops(trace):
        if str(hop.get("role") or "") != "auth" or _trace_hop_failed(hop):
            continue
        hop_flags = hop.get("flags") if isinstance(hop.get("flags"), dict) else {}
        if not (hop_flags.get("aa") or hop.get("answer")):
            continue
        for line in hop.get("answer") or []:
            parsed = parse_rr_line(line)
            if not parsed:
                continue
            if normalize_name(parsed.get("rrname") or "") != normalized_fqdn:
                continue
            rrtype = str(parsed.get("rrtype") or "").upper().strip()
            value = _normalize_answer_record_value(rrtype, parsed.get("rrvalue") or "")
            if rrtype and value:
                observed[rrtype].add(value)
    return trace_available, {key: sorted(values) for key, values in observed.items()}, observed


def _registration_check_evidence(snapshot, host):
    flags = (snapshot.flags or {}) if snapshot else {}
    observed = flags.get("registrationInfo") if isinstance(flags.get("registrationInfo"), dict) else {}
    domain_name = normalize_name(getattr(getattr(host, "domain", None), "domain", "") or "")
    environment = str(getattr(getattr(host, "domain", None), "environment", "") or "prod")
    baseline = None
    if domain_name:
        baseline = DnsTrustRegistrationBaseline.objects.filter(environment=environment, domain=domain_name, enabled=True).first()
    evidence = {
        "available": bool(observed.get("available") or baseline),
        "domain": domain_name,
        "baselineAvailable": bool(baseline),
        "observedAvailable": bool(observed.get("available")),
        "baseline": {},
        "observed": {
            "registrar": str(observed.get("registrar") or ""),
            "statuses": list(observed.get("statuses") or []),
            "nsNames": list(observed.get("nsNames") or []),
            "expiresAt": str(observed.get("expiresAt") or ""),
        },
        "reasons": [],
        "tampered": False,
        "reason": "",
    }
    hold_statuses = {
        "client hold", "server hold", "clienthold", "serverhold",
        "pending delete", "pendingdelete", "redemption period", "redemptionperiod",
    }
    if not baseline:
        evidence["reason"] = "missing_registration_baseline"
        evidence["evaluationMode"] = "baseline_free"
        if observed.get("available"):
            observed_statuses = {
                str(item).strip().lower()
                for item in (observed.get("statuses") or [])
                if str(item or "").strip()
            }
            if observed_statuses & hold_statuses:
                evidence["reasons"] = ["registration_status_suspended"]
                evidence["tampered"] = True
                evidence["reason"] = ""
                evidence["fallbackMethod"] = "observed_registration_status_hold"
        return evidence
    evidence["baseline"] = {
        "registrar": str(baseline.registrar or ""),
        "statuses": list(baseline.statuses or []),
        "nsNames": list(baseline.ns_names or []),
        "expiresAt": str(baseline.expires_at or ""),
    }
    if not observed.get("available"):
        evidence["reason"] = str(observed.get("reason") or "missing_registration_probe")
        return evidence
    reasons = []
    baseline_registrar = normalize_name(baseline.registrar)
    observed_registrar = normalize_name(observed.get("registrar"))
    if baseline_registrar and observed_registrar and baseline_registrar != observed_registrar:
        reasons.append("registrar_changed")
    observed_statuses = {str(item).strip().lower() for item in (observed.get("statuses") or []) if str(item or "").strip()}
    baseline_statuses = {str(item).strip().lower() for item in (baseline.statuses or []) if str(item or "").strip()}
    if observed_statuses & hold_statuses and not (baseline_statuses & hold_statuses):
        reasons.append("registration_status_suspended")
    baseline_ns = {normalize_name(item) for item in (baseline.ns_names or []) if normalize_name(item)}
    observed_ns = {normalize_name(item) for item in (observed.get("nsNames") or []) if normalize_name(item)}
    if baseline_ns and observed_ns and baseline_ns.isdisjoint(observed_ns):
        reasons.append("registration_ns_changed")
    evidence["reasons"] = sorted(set(reasons))
    evidence["tampered"] = bool(evidence["reasons"])
    evidence["reason"] = "" if evidence["tampered"] else ""
    return evidence


def _multi_probe_consensus_evidence(snapshot, host):
    flags = (snapshot.flags or {}) if snapshot else {}
    provided = flags.get("multiProbeConsensus") if isinstance(flags.get("multiProbeConsensus"), dict) else None
    if provided:
        result = dict(provided)
        result.setdefault("available", True)
        result.setdefault("source", "snapshot_flag")
        return result
    evidence = {
        "available": False,
        "source": "recent_snapshots",
        "nodeCount": 0,
        "nodes": [],
        "consensus": "unknown",
        "reason": "no_peer_nodes",
    }
    if not host or not getattr(host, "id", None):
        return evidence
    try:
        current_node = str(getattr(snapshot, "node_code", "") or getattr(snapshot, "region_code", "") or "")
        since = timezone.now() - timedelta(minutes=10)
        peers = list(
            DnsObservationSnapshot.objects.filter(
                host=host,
                create_time__gte=since,
            )
            .exclude(pk=getattr(snapshot, "pk", None))
            .order_by("-create_time")[:20]
        )
        node_map = {}
        for item in [snapshot] + peers:
            node_key = str(getattr(item, "node_code", "") or getattr(item, "region_code", "") or "unknown")
            if node_key in node_map:
                continue
            node_map[node_key] = {
                "nodeCode": str(getattr(item, "node_code", "") or ""),
                "regionCode": str(getattr(item, "region_code", "") or ""),
                "rcode": str(getattr(item, "rcode", "") or ""),
                "uniqueIps": sorted(str(ip) for ip in (item.unique_ip_set or []) if str(ip or "").strip()),
                "isCurrent": item.pk == getattr(snapshot, "pk", None),
            }
        evidence["nodes"] = list(node_map.values())
        evidence["nodeCount"] = len(node_map)
        if len(node_map) < 2:
            evidence["reason"] = "no_peer_nodes"
            return evidence
        signatures = {(item["rcode"], tuple(item["uniqueIps"])) for item in node_map.values()}
        evidence["available"] = True
        evidence["consensus"] = "agree" if len(signatures) == 1 else "divergent"
        evidence["reason"] = ""
    except Exception as exc:
        evidence["reason"] = "%s: %s" % (type(exc).__name__, str(exc)[:100])
    return evidence


def _build_tld_root_layer_evidence(snapshot, zone_domain, tld_baseline=None, baseline_missing=False, baseline_stale=False):
    """构建根区 TLD 委派证据（根服务器对 <tld> NS 的响应）。"""
    tld = _root_tld_name(zone_domain)
    flags = snapshot.flags if snapshot and isinstance(getattr(snapshot, "flags", None), dict) else {}
    probe = flags.get("tldRootProbe") if isinstance(flags.get("tldRootProbe"), dict) else None
    baseline_ns = sorted({normalize_name(item) for item in (getattr(tld_baseline, "ns_names", []) or []) if normalize_name(item)})
    baseline_glue = sorted({str(item or "").strip() for item in (getattr(tld_baseline, "glue_ips", []) or []) if str(item or "").strip()})
    evidence = {
        "available": False,
        "evaluable": False,
        "tld": tld,
        "source": "tldRootProbe",
        "reason": "",
        "mode": "",
        "baselineNs": baseline_ns,
        "baselineGlueIps": baseline_glue,
        "observedNs": [],
        "observedGlueIps": [],
        "rootServerCount": 0,
        "rootSuccessCount": 0,
        "rootFailureCount": 0,
        "rootRespondedCount": 0,
        "normalServerCount": 0,
        "deletedServerCount": 0,
        "tamperedServerCount": 0,
        "failedServerCount": 0,
        "outcomes": [],
        "baselineMissing": bool(baseline_missing),
        "baselineStale": bool(baseline_stale),
        "baselineEgressVersion": str(getattr(tld_baseline, "egress_version", "") or ""),
    }
    if baseline_missing:
        evidence["reason"] = "tld_root_baseline_missing"
        return evidence, False, False
    if baseline_stale:
        evidence["reason"] = "tld_root_baseline_stale"
        return evidence, False, False
    if not isinstance(probe, dict) or not probe.get("available"):
        evidence["reason"] = "missing_tld_root_probe"
        return evidence, False, False
    outcomes = [item for item in (probe.get("outcomes") or []) if isinstance(item, dict)]
    evidence["available"] = True
    evidence["rootServerCount"] = int(probe.get("serverCount") or len({item.get("server") for item in outcomes if item.get("server")}))
    evidence["rootSuccessCount"] = int(probe.get("successCount") or len([item for item in outcomes if item.get("success")]))
    evidence["rootFailureCount"] = int(probe.get("failureCount") or (len(outcomes) - evidence["rootSuccessCount"]))
    evidence["observedNs"] = sorted({normalize_name(item) for item in (probe.get("observedNs") or []) if normalize_name(item)})
    evidence["observedGlueIps"] = sorted({str(item or "").strip() for item in (probe.get("observedGlueIps") or []) if str(item or "").strip()})
    baseline_ns_set = set(baseline_ns)
    baseline_glue_set = set(baseline_glue)
    classified = []
    normal_count = deleted_count = tampered_count = failed_count = responded_count = 0
    responded_servers = set()
    for outcome in outcomes:
        server = str(outcome.get("server") or "")
        rcode = str(outcome.get("rcode") or "").upper()
        error_kind = str(outcome.get("errorKind") or outcome.get("error_kind") or "").strip().lower()
        ns_set = {normalize_name(item) for item in (outcome.get("ns") or outcome.get("nsNames") or []) if normalize_name(item)}
        glue_set = {str(item or "").strip() for item in (outcome.get("glueIps") or outcome.get("glue_ips") or []) if str(item or "").strip()}
        kind = "failed"
        detail = outcome
        if rcode in {"NOERROR", "NXDOMAIN"} and (not error_kind or rcode == "NXDOMAIN"):
            responded_count += 1
            responded_servers.add(server)
            if rcode == "NXDOMAIN":
                kind = "deleted"
                deleted_count += 1
            elif not ns_set:
                kind = "deleted"
                deleted_count += 1
            elif baseline_ns_set and ns_set != baseline_ns_set:
                kind = "tampered"
                tampered_count += 1
            elif baseline_glue_set and glue_set and baseline_glue_set.isdisjoint(glue_set):
                kind = "tampered"
                tampered_count += 1
            else:
                kind = "normal"
                normal_count += 1
        else:
            failed_count += 1
        detail = dict(outcome)
        detail["classification"] = kind
        detail["observedNs"] = sorted(ns_set)
        detail["observedGlueIps"] = sorted(glue_set)
        classified.append(detail)
    evidence.update(
        {
            "rootRespondedCount": responded_count,
            "normalServerCount": normal_count,
            "deletedServerCount": deleted_count,
            "tamperedServerCount": tampered_count,
            "failedServerCount": failed_count,
            "outcomes": classified,
        }
    )
    distinct_responded = len({item for item in responded_servers if item})
    if distinct_responded < 2:
        evidence["reason"] = "insufficient_root_responses"
        return evidence, False, False
    evidence["evaluable"] = True
    if normal_count > 0 and deleted_count == 0 and tampered_count == 0:
        evidence["mode"] = "delegation_ok"
        evidence["reason"] = ""
    elif normal_count > 0 and (deleted_count > 0 or tampered_count > 0):
        evidence["mode"] = "conflicting_root_responses"
        evidence["reason"] = "conflicting_root_responses"
    elif tampered_count >= 2:
        evidence["mode"] = "tld_tampered"
        evidence["reason"] = ""
    elif deleted_count >= 2:
        evidence["mode"] = "tld_deleted"
        evidence["reason"] = ""
    else:
        evidence["mode"] = "inconclusive"
        evidence["reason"] = "insufficient_root_agreement"
    return evidence, evidence["mode"] == "tld_deleted", evidence["mode"] == "tld_tampered"


IANA_TLD_LIST_FILE = os.path.join(os.path.dirname(__file__), "data", "iana_tlds.txt")


@lru_cache(maxsize=1)
def _bundled_iana_tld_names():
    """加载随代码发布的 IANA 根区 TLD 有限集合。"""
    names = set()
    try:
        with open(IANA_TLD_LIST_FILE, "r", encoding="utf-8") as handle:
            for line in handle:
                raw = line.strip()
                if not raw or raw.startswith("#"):
                    continue
                name = normalize_name(raw)
                if name:
                    names.add(name)
    except OSError:
        pass
    return frozenset(names)


def is_known_tld_name(tld_name):
    """判断是否为已知顶级域：IANA 根区列表或历史 TLD 基线中存在。

    仅对“曾经存在/已纳入根区列表”的 TLD 才可能判定 tld_deleted；
    随便输入的未分配字符串（如 rutld）不属于顶级域消失。
    """
    normalized = normalize_name(tld_name)
    if not normalized or "." in normalized:
        return False
    if normalized in _bundled_iana_tld_names():
        return True
    return DnsTrustTldBaseline.objects.filter(tld=normalized).exists()


def _build_tld_root_baseline_free_evidence(snapshot, tld_name, known_tld=True):
    """无可用根区 TLD 基线时，用多台根服务器的响应一致性做兜底判定。"""
    flags = snapshot.flags if snapshot and isinstance(getattr(snapshot, "flags", None), dict) else {}
    probe = flags.get("tldRootProbe") if isinstance(flags.get("tldRootProbe"), dict) else None
    evidence = {
        "available": False,
        "evaluable": False,
        "tld": tld_name,
        "source": "tldRootProbe",
        "reason": "",
        "mode": "",
        "baselineFree": True,
        "fallbackMethod": "multi_root_consensus",
        "baselineNs": [],
        "baselineGlueIps": [],
        "observedNs": [],
        "observedGlueIps": [],
        "rootServerCount": 0,
        "rootSuccessCount": 0,
        "rootFailureCount": 0,
        "rootRespondedCount": 0,
        "normalServerCount": 0,
        "deletedServerCount": 0,
        "tamperedServerCount": 0,
        "failedServerCount": 0,
        "tldKnown": bool(known_tld),
        "outcomes": [],
    }
    if not isinstance(probe, dict) or not probe.get("available"):
        evidence["reason"] = "missing_tld_root_probe"
        return evidence, False, False
    outcomes = [item for item in (probe.get("outcomes") or []) if isinstance(item, dict)]
    evidence["available"] = True
    evidence["rootServerCount"] = int(probe.get("serverCount") or len({item.get("server") for item in outcomes if item.get("server")}))
    evidence["rootSuccessCount"] = int(probe.get("successCount") or len([item for item in outcomes if item.get("success")]))
    evidence["rootFailureCount"] = int(probe.get("failureCount") or (len(outcomes) - evidence["rootSuccessCount"]))
    observed_ns = set()
    observed_glue = set()
    responded_servers = set()
    deleted_servers = set()
    ns_groups = defaultdict(set)
    success_count = 0
    deleted_count = 0
    unknown_count = 0
    normal_count = 0
    failed_count = 0
    classified = []
    for outcome in outcomes:
        server = str(outcome.get("server") or "")
        rcode = str(outcome.get("rcode") or "").upper()
        error_kind = str(outcome.get("errorKind") or outcome.get("error_kind") or "").strip().lower()
        ns_set = {normalize_name(item) for item in (outcome.get("ns") or outcome.get("nsNames") or []) if normalize_name(item)}
        glue_set = {str(item or "").strip() for item in (outcome.get("glueIps") or outcome.get("glue_ips") or []) if str(item or "").strip()}
        observed_ns |= ns_set
        observed_glue |= glue_set
        detail = dict(outcome)
        detail["observedNs"] = sorted(ns_set)
        detail["observedGlueIps"] = sorted(glue_set)
        if rcode in {"NOERROR", "NXDOMAIN"} and (not error_kind or rcode == "NXDOMAIN"):
            responded_servers.add(server)
            if rcode == "NXDOMAIN" or not ns_set:
                if known_tld:
                    deleted_count += 1
                    deleted_servers.add(server)
                    detail["classification"] = "deleted"
                else:
                    unknown_count += 1
                    detail["classification"] = "unknown_tld"
                success_count += 1
            else:
                ns_groups[tuple(sorted(ns_set))].add(server)
                normal_count += 1
                success_count += 1
                detail["classification"] = "delegation"
        else:
            failed_count += 1
            detail["classification"] = "failed"
        classified.append(detail)
    evidence.update(
        {
            "observedNs": sorted(observed_ns),
            "observedGlueIps": sorted(observed_glue),
            "rootRespondedCount": len({item for item in responded_servers if item}),
            "normalServerCount": normal_count,
            "deletedServerCount": deleted_count,
            "failedServerCount": failed_count,
            "rootSuccessCount": success_count,
            "rootFailureCount": failed_count,
            "outcomes": classified,
        }
    )
    if len({item for item in responded_servers if item}) < 2:
        evidence["reason"] = "insufficient_root_responses"
        return evidence, False, False
    evidence["evaluable"] = True
    deleted_hit = False
    tampered_hit = False
    if not known_tld and unknown_count > 0 and not ns_groups:
        evidence["mode"] = "unknown_tld"
        evidence["reason"] = "unknown_tld_not_in_root_zone"
        evidence["deletedServerCount"] = 0
        evidence["normalServerCount"] = normal_count
        return evidence, False, False
    if deleted_count >= 2 and not ns_groups:
        evidence["mode"] = "tld_deleted"
        deleted_hit = True
    elif ((deleted_count + unknown_count) > 0 and ns_groups) or len(ns_groups) > 1:
        evidence["mode"] = "root_responses_inconsistent"
        evidence["reason"] = "root_response_conflict"
        tampered_hit = True
    elif len(ns_groups) == 1:
        evidence["mode"] = "delegation_consistent"
    else:
        evidence["mode"] = "inconclusive"
        evidence["reason"] = "insufficient_root_agreement"
    return evidence, deleted_hit, tampered_hit


def evaluate_snapshot(snapshot, allowed_risks=None):
    host = snapshot.host
    if not host:
        return
    current_egress_version = get_dnsrisk_egress_version()
    zone_host = get_zone_reference_host(host)
    host_records = list(host.baseline_records.all())
    original_host_records = list(host_records)
    zone_domain = normalize_name(snapshot.zone_domain or host.domain.domain)
    zone_records = get_zone_related_baseline_records(zone_host, zone_domain) if zone_host else host_records
    is_prod_environment = str(getattr(getattr(host, "domain", None), "environment", "")) == "prod"
    # 基线缺失不应按环境豁免：靶场/临时情报主机没有基线时同样必须返回 insufficient_baseline，
    # 否则情报检测任务对生产库中不存在的域名会把“无法判断”误报成 normal。
    baseline_missing = bool(not original_host_records)
    baseline_stale = False
    if current_egress_version:
        for candidate_host in {item.id: item for item in (host, zone_host) if item is not None}.values():
            if str(getattr(getattr(candidate_host, "domain", None), "environment", "")) != "prod":
                continue
            if str(candidate_host.baseline_egress_version or "") == current_egress_version:
                continue
            if candidate_host.baseline_records.exists():
                baseline_stale = True
                break
    if baseline_stale:
        # 出口版本变化后，旧基线不再参与任何基线比较，避免路由/延迟/NS/Glue 视角差异再次误报
        host_records = []
        zone_records = []
    observed_records = list(snapshot.records.all())
    fqdn = normalize_name(snapshot.fqdn)
    delegation_ns_names = []
    delegation_ns_glue = []
    strict_external_delegation = bool(current_egress_version and is_prod_environment)
    if not baseline_stale and zone_host:
        delegation_obj = DnsTrustDelegationBaseline.objects.filter(host=zone_host).first()
        if delegation_obj:
            delegation_version = str(delegation_obj.egress_version or "")
            if not current_egress_version or delegation_version == current_egress_version:
                delegation_ns_names = delegation_obj.ns_names or []
                delegation_ns_glue = delegation_obj.glue_ips or []

    primary_expected = set(values_from_records(host_records, rrname=fqdn, section=DnsTrustRecordBaseline.SECTION_ANSWER))
    primary_observed = set(values_from_records(observed_records, rrname=fqdn, section=DnsTrustRecordBaseline.SECTION_ANSWER))
    expected_primary_types = {
        str(item.rrtype or "").upper()
        for item in host_records
        if normalize_name(item.rrname) == fqdn and item.section == DnsTrustRecordBaseline.SECTION_ANSWER
        and str(item.rrtype or "").upper()
    }
    record_deletion_hit, expected_fingerprints, observed_fingerprints = _material_record_deletion_state(
        host_records,
        observed_records,
        fqdn,
        snapshot.rcode,
    )
    (
        missing_record_hit,
        missing_record_evidence,
        missing_record_summary,
        record_value_drift_hit,
        record_value_drift_evidence,
        record_value_drift_summary,
    ) = _evaluate_record_presence_and_drift(host_records, observed_records, fqdn)
    response_available_for_record_compare = bool(
        str(snapshot.rcode or "").upper() == "NOERROR" and not str(snapshot.error_kind or "").strip()
    )
    if not response_available_for_record_compare:
        missing_record_hit = False
        record_value_drift_hit = False
        missing_record_evidence["skippedReason"] = str(snapshot.error_kind or snapshot.rcode or "response_unavailable")
        record_value_drift_evidence["skippedReason"] = str(snapshot.error_kind or snapshot.rcode or "response_unavailable")
        missing_record_summary = "当前响应不可用，暂不比较记录类型缺失"
        record_value_drift_summary = "当前响应不可用，暂不比较记录值漂移"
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
    resolver_view = {
        "observedNs": sorted(_normalize_dns_value_set(observed_ns_names)),
        "observedNsGlueIps": sorted(_normalize_ip_value_set(observed_ns_glue)),
        "answerIps": sorted(
            _normalize_ip_value_set(
                [
                    item.rrvalue
                    for item in observed_records
                    if item.section == DnsTrustRecordBaseline.SECTION_ANSWER
                    and normalize_name(item.rrname) == fqdn
                    and str(item.rrtype or "").upper() in {"A", "AAAA"}
                ]
            )
        ),
    }
    resolution_path_hit, resolution_path_evidence, resolution_path_summary = _build_resolution_path_evidence(
        snapshot,
        zone_domain,
        baseline_ns_names,
        baseline_ns_glue,
        delegation_ns_names=delegation_ns_names,
        delegation_ns_glue=delegation_ns_glue,
        strict_external_delegation=strict_external_delegation,
        resolver_view=resolver_view,
    )
    resolution_path_evidence["baselineEgressStale"] = baseline_stale
    resolution_path_evidence["egressVersion"] = current_egress_version
    resolution_path_evidence["baselineProvenance"] = {
        "egressVersion": current_egress_version,
        "approvalBatchId": host.baseline_batch_id,
        "approvedBy": getattr(getattr(host, "baseline_approved_by", None), "username", ""),
        "approvedAt": host.baseline_approved_at.isoformat() if host.baseline_approved_at else "",
        "source": str(host.baseline_source or ""),
        "note": str(host.baseline_note or ""),
        "delegationCaptured": bool(delegation_ns_names or delegation_ns_glue),
    }
    dnssec_validation = (snapshot.flags or {}).get("dnssecValidation")
    if isinstance(dnssec_validation, dict):
        resolution_path_evidence["dnssecValidation"] = dnssec_validation
        if dnssec_validation.get("status") == "invalid":
            dnssec_reasons = list(dnssec_validation.get("reasons") or [])
            if dnssec_reasons:
                resolution_path_evidence["traceMismatchReasons"] = sorted(
                    set(resolution_path_evidence.get("traceMismatchReasons") or []) | {"dnssec_validation_failed"}
                )
                resolution_path_hit = True
                resolution_path_summary = "需复核异常：DNSSEC 链验证失败（%s）" % ",".join(dnssec_reasons[:4])
    latency_distribution_hit, latency_distribution_evidence, latency_distribution_summary = _evaluate_latency_distribution_evidence(snapshot)
    route_path_hit, route_path_evidence, route_path_summary = _evaluate_route_path_evidence(snapshot)

    baseline_free = bool(baseline_stale or baseline_missing)
    baseline_insufficient = baseline_free
    root_layer_evidence, root_unreachable, root_no_service = _build_root_layer_evidence(snapshot)
    root_evidence_evaluable = bool(root_layer_evidence.get("evaluable"))
    tld_layer_evidence = _build_tld_layer_evidence(snapshot)
    tld_evidence_evaluable = bool(tld_layer_evidence.get("evaluable"))
    tld_mode = str(tld_layer_evidence.get("mode") or "")
    tld_availability_evidence, tld_unreach_hit, tld_no_service_hit = _build_tld_availability_evidence(tld_layer_evidence)

    tld_name = _root_tld_name(zone_domain)
    tld_environment = str(getattr(getattr(host, "domain", None), "environment", "") or "prod")
    tld_baseline = DnsTrustTldBaseline.objects.filter(environment=tld_environment, tld=tld_name).first()
    tld_baseline_from_prod_fallback = False
    if tld_baseline is None and tld_environment != DnsTrustDomain.ENV_PROD:
        # 临时情报主机/靶场主机没有独立 TLD 基线时，复用当前生产环境的根区 TLD 基线。
        tld_baseline = DnsTrustTldBaseline.objects.filter(environment=DnsTrustDomain.ENV_PROD, tld=tld_name).first()
        tld_baseline_from_prod_fallback = tld_baseline is not None
    tld_baseline_missing = tld_baseline is None
    tld_baseline_stale = bool(
        tld_baseline
        and current_egress_version
        and (is_prod_environment or tld_baseline_from_prod_fallback)
        and str(tld_baseline.egress_version or "") != current_egress_version
    )
    tld_baseline_usable = not (tld_baseline_missing or tld_baseline_stale)
    if tld_baseline_usable:
        tld_root_evidence, tld_deleted_hit, tld_tampered_hit = _build_tld_root_layer_evidence(
            snapshot,
            zone_domain,
            tld_baseline=tld_baseline,
            baseline_missing=False,
            baseline_stale=False,
        )
    else:
        # 没有可用 TLD 基线时不再返回基线不足，改用多台根服务器响应一致性兜底判断；
        # 仅对根区历史已存在的 TLD 才把 NXDOMAIN 归为顶级域消失，未分配字符串不算删除。
        tld_root_evidence, tld_deleted_hit, tld_tampered_hit = _build_tld_root_baseline_free_evidence(
            snapshot,
            tld_name,
            known_tld=is_known_tld_name(tld_name),
        )
        tld_root_evidence["baselineMissing"] = bool(tld_baseline_missing)
        tld_root_evidence["baselineStale"] = bool(tld_baseline_stale)
    if tld_baseline_usable and str(tld_root_evidence.get("mode") or "") == "conflicting_root_responses":
        # 多台根服务器响应互相矛盾属于可疑变更，不再用“证据不足”占用风险状态
        tld_tampered_hit = True
    if tld_deleted_hit:
        tld_root_status = DnsRiskVerdictLatest.STATUS_SUSPICIOUS
    elif tld_tampered_hit:
        tld_root_status = DnsRiskVerdictLatest.STATUS_SUSPICIOUS
    else:
        # 根区探测响应不足/无法归因时，不输出证据缺失状态，按未发现异常处理并保留底层证据
        tld_root_status = DnsRiskVerdictLatest.STATUS_NORMAL
    tld_root_insufficient_reason = ""

    if tld_deleted_hit:
        tld_deleted_summary = "高置信异常：根区中顶级域 %s 的委派被删除/缺失" % tld_name
    elif str(tld_root_evidence.get("mode") or "") == "unknown_tld":
        tld_deleted_summary = "该标识不在根区已委派/历史基线 TLD 列表中，不属于顶级域消失风险"
    else:
        tld_deleted_summary = "未发现顶级域被删除风险"
    if tld_tampered_hit:
        if str(tld_root_evidence.get("mode") or "") in {"root_responses_inconsistent", "conflicting_root_responses"}:
            tld_tampered_summary = "需复核异常：多台根服务器对顶级域 %s 的委派响应不一致" % tld_name
        else:
            tld_tampered_summary = "高置信异常：根区中顶级域 %s 的委派 NS/Glue 被篡改，与可信基线不一致" % tld_name
    else:
        tld_tampered_summary = "未发现顶级域被篡改风险"
    tld_deleted_evidence = {
        "tld": tld_name,
        "evaluationMode": "baseline_comparison" if tld_baseline_usable else "baseline_free",
        "rootTldLayer": tld_root_evidence,
        "baselineNs": tld_root_evidence.get("baselineNs") or [],
        "baselineGlueIps": tld_root_evidence.get("baselineGlueIps") or [],
        "observedNs": tld_root_evidence.get("observedNs") or [],
        "observedGlueIps": tld_root_evidence.get("observedGlueIps") or [],
    }
    if tld_baseline_from_prod_fallback:
        tld_deleted_evidence["baselineSourceEnvironment"] = DnsTrustDomain.ENV_PROD
    tld_tampered_evidence = dict(tld_deleted_evidence)
    if tld_root_insufficient_reason:
        tld_deleted_evidence["insufficientReason"] = tld_root_insufficient_reason
        tld_tampered_evidence["insufficientReason"] = tld_root_insufficient_reason

    unique_ip_set = set(snapshot.unique_ip_set)
    ip_classes = {classify_ip_class(item) for item in unique_ip_set if item}
    # TTL 边界只取该 fqdn 主记录（answer 段、rrname==fqdn）的基线，与被比较的 primary_ttls 口径一致；
    # 否则同名主机下其它 rrname 的基线会把主记录的越界拖宽（漏报）或凭空造出边界（误报）
    primary_baseline_records = [
        item
        for item in host_records
        if normalize_name(item.rrname) == fqdn and item.section == DnsTrustRecordBaseline.SECTION_ANSWER
    ]
    ttl_min = min([item.ttl_min for item in primary_baseline_records if item.ttl_min is not None] or [0])
    ttl_max = max([item.ttl_max for item in primary_baseline_records if item.ttl_max is not None] or [0])
    expected_ns_names = set(baseline_ns_names) | set(delegation_ns_names)
    expected_ns_ips = set(baseline_ns_glue) | set(delegation_ns_glue)
    ns_layer_evidence = _build_ns_layer_evidence(
        snapshot,
        resolution_path_evidence,
        tld_layer_evidence,
        expected_ns_names,
        expected_ns_ips,
        delegation_ns_names,
        delegation_ns_glue,
    )
    trace_terminal_ns = set(ns_layer_evidence["traceTerminalNs"])
    tld_delegation_ns = set(ns_layer_evidence["tldDelegationNs"])
    # 终端 NS 只有在被检测对象本身是主域 apex 时才属于与主域基线同一层级；
    # 子域可能已被委派到下级 zone，其 NS 变化由 delegationChain 基线单独比对。
    trace_ns_sets = [item for item in (
        [tld_delegation_ns] + ([trace_terminal_ns] if fqdn == zone_domain else [])
    ) if item]
    trace_terminal_ips = set(ns_layer_evidence["traceTerminalIps"])
    tld_delegation_glue = set(ns_layer_evidence["tldDelegationGlueIps"])
    authority_answer_ips = set(ns_layer_evidence["authorityAnswerIps"])
    baseline_zone_ns, baseline_zone_glue = ({}, {})
    delegation_chain_ns_mismatches = []
    delegation_chain_glue_mismatches = []
    observed_delegation_chain = (snapshot.flags or {}).get("delegationChain") if isinstance((snapshot.flags or {}).get("delegationChain"), list) else []
    if not baseline_insufficient and observed_delegation_chain:
        baseline_zone_ns, baseline_zone_glue = _baseline_delegation_chain_map(list(host_records) + list(zone_records))
        for item in observed_delegation_chain:
            if not isinstance(item, dict):
                continue
            zone_name = normalize_name(item.get("zone") or "")
            if not zone_name:
                continue
            observed_ns = {
                normalize_name(value)
                for value in (item.get("nsNames") or [])
                if normalize_name(value)
            }
            baseline_ns = set(baseline_zone_ns.get(zone_name) or [])
            if baseline_ns and observed_ns and _ns_sets_materially_differ(
                sorted(baseline_ns), sorted(observed_ns), zone_domain
            ):
                delegation_chain_ns_mismatches.append(
                    {
                        "zone": zone_name,
                        "baselineNs": sorted(baseline_ns),
                        "observedNs": sorted(observed_ns),
                    }
                )
            observed_glue = {
                str(ip or "").strip()
                for ip in (item.get("glueIps") or [])
                if str(ip or "").strip()
            }
            baseline_glue = set(baseline_zone_glue.get(zone_name) or [])
            if baseline_glue and observed_glue and _material_ns_ip_mismatch(baseline_glue, observed_glue):
                delegation_chain_glue_mismatches.append(
                    {
                        "zone": zone_name,
                        "baselineGlueIps": sorted(baseline_glue),
                        "observedGlueIps": sorted(observed_glue),
                    }
                )
    delegation_chain_ns_hit = bool(delegation_chain_ns_mismatches)
    delegation_chain_glue_hit = bool(delegation_chain_glue_mismatches)
    authoritative_observed_ips = (
        tld_delegation_glue
        if fqdn != zone_domain
        else (tld_delegation_glue or trace_terminal_ips)
    )

    preliminary_snapshot_ns_candidate = bool(
        expected_ns_names
        and observed_ns_names
        and _ns_sets_materially_differ(
            sorted(_normalize_dns_value_set(expected_ns_names)),
            sorted(_normalize_dns_value_set(observed_ns_names)),
            zone_domain,
        )
    )
    preliminary_trace_ns_diff = any(
        _ns_sets_materially_differ(
            sorted(_normalize_dns_value_set(expected_ns_names)),
            sorted(_normalize_dns_value_set(ns_set)),
            zone_domain,
        )
        for ns_set in trace_ns_sets
    ) if expected_ns_names else False
    preliminary_zone_ip_hit = bool(
        expected_ns_ips
        and authoritative_observed_ips
        and _material_ns_ip_mismatch(expected_ns_ips, authoritative_observed_ips)
    )
    snapshot_zone_ip_candidate = bool(_material_ns_ip_mismatch(baseline_ns_glue, observed_ns_glue))
    ns_host_candidate = bool(
        _is_ns_host(host)
        and primary_expected
        and primary_observed
        and _material_ns_ip_mismatch(primary_expected, primary_observed)
    )
    needs_history = bool(
        preliminary_snapshot_ns_candidate
        or preliminary_trace_ns_diff
        or preliminary_zone_ip_hit
        or snapshot_zone_ip_candidate
        or ns_host_candidate
    )
    historical_variation = (
        _historical_ns_variation(host, snapshot, zone_domain)
        if needs_history else {"available": False, "snapshotCount": 0, "nsNames": [], "glueIps": [], "nodes": []}
    )
    historical_ns_names = set(historical_variation.get("nsNames") or [])
    historical_glue_ips = set(historical_variation.get("glueIps") or [])
    comparison_ns_names = expected_ns_names | historical_ns_names
    comparison_ns_ips = expected_ns_ips | historical_glue_ips

    snapshot_ns_candidate = bool(
        comparison_ns_names
        and observed_ns_names
        and _ns_sets_materially_differ(
            sorted(_normalize_dns_value_set(comparison_ns_names)),
            sorted(_normalize_dns_value_set(observed_ns_names)),
            zone_domain,
        )
    )
    trace_ns_diff = any(
        _ns_sets_materially_differ(
            sorted(_normalize_dns_value_set(comparison_ns_names)),
            sorted(_normalize_dns_value_set(ns_set)),
            zone_domain,
        )
        for ns_set in trace_ns_sets
    ) if comparison_ns_names else False
    baseline_free_ns_name_reasons = []
    if baseline_free and fqdn == zone_domain:
        # 只有被检测对象就是主域 apex 时，TLD 委派 NS / 权威自报 NS / 递归 NS
        # 才处于同一委派层级；子域可能被单独委派给下级 zone，跨层比较会误报。
        if tld_delegation_ns and trace_terminal_ns and _ns_sets_materially_differ(
            sorted(_normalize_dns_value_set(tld_delegation_ns)),
            sorted(_normalize_dns_value_set(trace_terminal_ns)),
            zone_domain,
        ):
            baseline_free_ns_name_reasons.append("delegation_ns_vs_authority_ns")
        if observed_ns_names:
            normalized_resolver_ns = sorted(_normalize_dns_value_set(observed_ns_names))
            for label, trace_ns in (("tld_delegation_ns", tld_delegation_ns), ("authority_ns", trace_terminal_ns)):
                if trace_ns and _ns_sets_materially_differ(
                    normalized_resolver_ns,
                    sorted(_normalize_dns_value_set(trace_ns)),
                    zone_domain,
                ):
                    baseline_free_ns_name_reasons.append("resolver_ns_vs_%s" % label)
                    break
    baseline_free_ns_name_hit = bool(baseline_free_ns_name_reasons)
    ns_name_recursive_fallback_hit = bool(
        not trace_ns_diff
        and not baseline_free_ns_name_hit
        and not delegation_chain_ns_hit
        and snapshot_ns_candidate
        and not baseline_insufficient
        and not trace_ns_sets
    )
    ns_name_hijack_hit = bool(trace_ns_diff or baseline_free_ns_name_hit or delegation_chain_ns_hit or ns_name_recursive_fallback_hit)
    ns_name_hijack_insufficient = False
    ns_name_status = (
        DnsRiskVerdictLatest.STATUS_SUSPICIOUS if ns_name_hijack_hit else DnsRiskVerdictLatest.STATUS_NORMAL
    )
    if delegation_chain_ns_hit and not trace_ns_diff and not baseline_free_ns_name_hit:
        ns_name_summary = "需复核异常：域名委派链 NS 与可信基线不一致（%s）" % ",".join(
            item["zone"] for item in delegation_chain_ns_mismatches[:3]
        )
    elif ns_name_recursive_fallback_hit:
        ns_name_summary = "需复核异常：递归返回的 NS 名称与可信基线存在实质性差异（缺少权威路径复核）"
    elif baseline_free_ns_name_hit and not trace_ns_diff:
        ns_name_summary = "需复核异常：权威链路 NS 名称与上级委派/解析结果不一致（无基线兜底判定）"
    elif baseline_free:
        ns_name_summary = "未发现重要域名 NS 名称劫持（无基线兜底判定）"
    else:
        ns_name_summary = (
            "需复核异常：权威链路 NS 名称与可信基线存在实质性差异"
            if ns_name_hijack_hit else "未发现重要域名 NS 名称劫持"
        )
    ns_name_evidence = {
        "baselineNs": sorted(comparison_ns_names),
        "observedNs": sorted(observed_ns_names),
        "nsLayer": ns_layer_evidence,
        "historicalVariation": historical_variation,
        "evaluationMode": "baseline_free" if baseline_free else "baseline_comparison",
        "delegationNs": sorted(_normalize_dns_value_set(tld_delegation_ns)),
        "terminalNs": sorted(_normalize_dns_value_set(trace_terminal_ns)),
    }
    if baseline_free_ns_name_reasons:
        ns_name_evidence["fallbackMethods"] = ["delegation_vs_authority_ns", "resolver_vs_trace_ns"]
        ns_name_evidence["fallbackReasons"] = sorted(set(baseline_free_ns_name_reasons))
    ns_name_evidence["delegationChain"] = observed_delegation_chain
    ns_name_evidence["delegationChainComparison"] = {
        "evaluationMode": "delegation_chain_baseline",
        "nsMismatches": delegation_chain_ns_mismatches,
        "glueMismatches": delegation_chain_glue_mismatches,
    }
    if ns_name_hijack_insufficient:
        ns_name_evidence["insufficientReason"] = ns_layer_evidence.get("reason") or "missing_ns_trace"

    zone_ip_hit = bool(
        comparison_ns_ips
        and authoritative_observed_ips
        and _material_ns_ip_mismatch(comparison_ns_ips, authoritative_observed_ips)
    )
    zone_ip_insufficient = bool(
        not zone_ip_hit
        and snapshot_zone_ip_candidate
        and not baseline_insufficient
        and not authoritative_observed_ips
    )
    ns_host_hit = False
    ns_host_insufficient = False
    if _is_ns_host(host) and primary_expected:
        if authority_answer_ips:
            ns_host_hit = bool(_material_ns_ip_mismatch(primary_expected, authority_answer_ips))
        elif ns_host_candidate and not baseline_insufficient:
            ns_host_insufficient = True
    baseline_free_ns_ip_reasons = []
    if baseline_free and fqdn == zone_domain:
        if tld_delegation_glue and trace_terminal_ips and _material_ns_ip_mismatch(
            tld_delegation_glue, trace_terminal_ips
        ):
            baseline_free_ns_ip_reasons.append("delegation_glue_vs_terminal_ip")
        authoritative_ips = tld_delegation_glue or trace_terminal_ips
        if observed_ns_glue and authoritative_ips and _material_ns_ip_mismatch(
            observed_ns_glue, authoritative_ips
        ):
            baseline_free_ns_ip_reasons.append("resolver_glue_vs_authority_ip")
    baseline_free_ns_ip_hit = bool(baseline_free_ns_ip_reasons)
    ns_ip_recursive_fallback_hit = bool(
        not zone_ip_hit
        and not ns_host_hit
        and not baseline_free_ns_ip_hit
        and not delegation_chain_glue_hit
        and not baseline_insufficient
        and (zone_ip_insufficient or ns_host_insufficient)
    )
    ns_ip_hijack_hit = bool(zone_ip_hit or ns_host_hit or baseline_free_ns_ip_hit or delegation_chain_glue_hit or ns_ip_recursive_fallback_hit)
    ns_ip_hijack_insufficient = False
    ns_ip_status = (
        DnsRiskVerdictLatest.STATUS_SUSPICIOUS if ns_ip_hijack_hit else DnsRiskVerdictLatest.STATUS_NORMAL
    )
    if delegation_chain_glue_hit and not (zone_ip_hit or ns_host_hit or baseline_free_ns_ip_hit):
        ns_ip_summary = "需复核异常：域名委派链 NS 地址与可信基线不一致（%s）" % ",".join(
            item["zone"] for item in delegation_chain_glue_mismatches[:3]
        )
    elif ns_ip_recursive_fallback_hit:
        ns_ip_summary = "需复核异常：递归返回的 NS 地址与可信基线完全失配（缺少权威链路 IP 复核）"
    elif baseline_free_ns_ip_hit and not (zone_ip_hit or ns_host_hit):
        ns_ip_summary = "需复核异常：权威链路 NS 地址与上级委派/解析结果不一致（无基线兜底判定）"
    elif baseline_free:
        ns_ip_summary = "未发现重要域名 NS IP 劫持（无基线兜底判定）"
    else:
        ns_ip_summary = (
            "需复核异常：权威链路 NS IP/Glue 与可信集合完全失配"
            if ns_ip_hijack_hit else "未发现重要域名 NS IP 劫持"
        )
    ns_ip_evidence = {
        "baselineGlueIps": sorted(comparison_ns_ips),
        "observedGlueIps": sorted(observed_ns_glue),
        "expected": sorted(primary_expected),
        "observed": sorted(primary_observed),
        "nsLayer": ns_layer_evidence,
        "historicalVariation": historical_variation,
        "evaluationMode": "baseline_free" if baseline_free else "baseline_comparison",
        "authoritativeIps": sorted(_normalize_ip_value_set(tld_delegation_glue or trace_terminal_ips)),
    }
    if baseline_free_ns_ip_reasons:
        ns_ip_evidence["fallbackMethods"] = ["delegation_glue_vs_terminal_ip", "resolver_glue_vs_authority_ip"]
        ns_ip_evidence["fallbackReasons"] = sorted(set(baseline_free_ns_ip_reasons))
    ns_ip_evidence["delegationChain"] = observed_delegation_chain
    ns_ip_evidence["delegationChainComparison"] = {
        "evaluationMode": "delegation_chain_baseline",
        "nsMismatches": delegation_chain_ns_mismatches,
        "glueMismatches": delegation_chain_glue_mismatches,
    }
    if ns_ip_hijack_insufficient:
        ns_ip_evidence["insufficientReason"] = (
            ns_layer_evidence.get("reason") or "missing_ns_ip_evidence"
        )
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

    # 重要域名应答内容/注册信息篡改 + 反向解析/多探测点证据
    registration_check_evidence = _registration_check_evidence(snapshot, host)
    reverse_dns_validation_evidence = (snapshot.flags or {}).get("reverseDnsValidation") if isinstance((snapshot.flags or {}).get("reverseDnsValidation"), dict) else {
        "available": False,
        "reason": "missing_reverse_dns_validation",
        "items": [],
        "mismatchCount": 0,
    }
    multi_probe_consensus = _multi_probe_consensus_evidence(snapshot, host)
    expected_answer_by_type = _answer_record_value_sets(host_records, fqdn, required_only=True)
    recursive_answer_by_type = {
        key: sorted(values)
        for key, values in _answer_record_value_sets(observed_records, fqdn, required_only=False).items()
    }
    trace_available, authorized_answer_by_type, authorized_answer_raw = _authoritative_answer_value_sets(snapshot, fqdn)
    answer_mismatch_types = {}
    for rrtype, expected_values in expected_answer_by_type.items():
        observed_values = authorized_answer_by_type.get(rrtype) or []
        if not observed_values:
            continue
        if set(expected_values).isdisjoint(set(observed_values)):
            answer_mismatch_types[rrtype] = {
                "baseline": sorted(expected_values),
                "observed": sorted(observed_values),
            }
    baseline_free_answer_mismatch_types = {}
    if baseline_free:
        for rrtype, recursive_values in recursive_answer_by_type.items():
            authorized_values = authorized_answer_by_type.get(rrtype) or []
            if recursive_values and authorized_values and set(recursive_values).isdisjoint(set(authorized_values)):
                baseline_free_answer_mismatch_types[rrtype] = {
                    "resolver": sorted(recursive_values),
                    "authoritative": sorted(authorized_values),
                }
    recursive_baseline_mismatch_types = {}
    recursive_answer_complete = bool(expected_answer_by_type) and all(
        bool(recursive_answer_by_type.get(rrtype))
        for rrtype in expected_answer_by_type.keys()
    )
    for rrtype, expected_values in expected_answer_by_type.items():
        recursive_values = recursive_answer_by_type.get(rrtype) or []
        if not recursive_values:
            continue
        if set(expected_values).isdisjoint(set(recursive_values)):
            recursive_baseline_mismatch_types[rrtype] = {
                "baseline": sorted(expected_values),
                "resolver": sorted(recursive_values),
            }
    registration_tampered = bool(registration_check_evidence.get("tampered"))
    ttl_path_hijack_evidence = (snapshot.flags or {}).get("ttlPathHijack") if isinstance((snapshot.flags or {}).get("ttlPathHijack"), dict) else {}
    path_hijack_hit = bool(ttl_path_hijack_evidence.get("hijacked"))
    edns_options = (snapshot.flags or {}).get("ednsOptions") or []
    extended_dns_errors = (snapshot.flags or {}).get("extendedDnsErrors") or [item for item in edns_options if isinstance(item, dict) and item.get("optionCode") == 15]
    report_channels = (snapshot.flags or {}).get("reportChannels") or [item for item in edns_options if isinstance(item, dict) and item.get("optionCode") == 18]
    root_mirror_info = (snapshot.flags or {}).get("rootMirrorInfo") if isinstance((snapshot.flags or {}).get("rootMirrorInfo"), dict) else {}
    domain_answer_hijack_hit = bool(
        answer_mismatch_types
        or baseline_free_answer_mismatch_types
        or recursive_baseline_mismatch_types
        or registration_tampered
        or path_hijack_hit
    )
    domain_answer_evidence_available = bool(authorized_answer_by_type) or bool(registration_check_evidence.get("observedAvailable"))
    if domain_answer_hijack_hit:
        domain_answer_status = DnsRiskVerdictLatest.STATUS_SUSPICIOUS
        if path_hijack_hit:
            domain_answer_summary = "需复核异常：TTL 定制路径探测发现解析路径劫持（跳数=%s）" % ttl_path_hijack_evidence.get("hijackHop")
        elif answer_mismatch_types:
            domain_answer_summary = "需复核异常：权威应答内容与基线不一致（%s）" % ",".join(sorted(answer_mismatch_types.keys())[:4])
        elif baseline_free_answer_mismatch_types:
            domain_answer_summary = "需复核异常：递归解析结果与权威应答内容不一致（%s）" % ",".join(sorted(baseline_free_answer_mismatch_types.keys())[:4])
        elif recursive_baseline_mismatch_types:
            domain_answer_summary = "需复核异常：递归解析应答内容与基线不一致（%s）" % ",".join(sorted(recursive_baseline_mismatch_types.keys())[:4])
        else:
            domain_answer_summary = "需复核异常：域名注册信息与基线不一致（%s）" % ",".join(registration_check_evidence.get("reasons") or [])
        domain_answer_insufficient_reason = ""
    elif baseline_insufficient:
        # 无可用主机基线时不再返回基线不足，改为基于递归/权威一致性、注册信息状态等兜底证据判断。
        domain_answer_status = DnsRiskVerdictLatest.STATUS_NORMAL
        domain_answer_summary = "未发现重要域名应答内容或注册信息篡改（无基线兜底判定）"
        domain_answer_insufficient_reason = ""
    elif expected_answer_by_type and (not trace_available or not authorized_answer_by_type):
        # 权威链路追踪不可用时，改用递归解析结果与基线比对：
        # 递归结果覆盖了基线要求的全部记录类型且一致，则判 normal；
        # 没有递归结果或基线要求的类型未覆盖，才返回证据不足。
        if recursive_answer_by_type and recursive_answer_complete:
            domain_answer_status = DnsRiskVerdictLatest.STATUS_NORMAL
            domain_answer_summary = "未发现重要域名应答内容或注册信息篡改（无权威链路证据，已按递归解析结果与基线比对）"
            domain_answer_insufficient_reason = ""
        elif snapshot.rcode == "NOERROR" and not snapshot.error_kind:
            missing_types = sorted(
                rrtype for rrtype in expected_answer_by_type.keys()
                if not (recursive_answer_by_type.get(rrtype) or [])
            )
            domain_answer_status = DnsRiskVerdictLatest.STATUS_SUSPICIOUS
            domain_answer_summary = "需复核异常：基线要求的应答记录在递归解析结果中缺失（%s）" % ",".join(missing_types[:4])
            domain_answer_insufficient_reason = ""
            recursive_baseline_mismatch_types["__missing__"] = {
                "baseline": sorted(expected_answer_by_type.keys()),
                "resolver": sorted(recursive_answer_by_type.keys()),
                "missingTypes": missing_types,
            }
        else:
            domain_answer_status = DnsRiskVerdictLatest.STATUS_NORMAL
            domain_answer_summary = "未发现重要域名应答内容或注册信息篡改（探测失败，不归因应答篡改）"
            domain_answer_insufficient_reason = ""
    else:
        domain_answer_status = DnsRiskVerdictLatest.STATUS_NORMAL
        domain_answer_summary = "未发现重要域名应答内容或注册信息篡改"
        domain_answer_insufficient_reason = ""
    domain_answer_evidence = {
        "fqdn": fqdn,
        "expectedByType": {key: sorted(values) for key, values in expected_answer_by_type.items()},
        "observedByType": authorized_answer_by_type,
        "resolverObservedByType": recursive_answer_by_type,
        "answerMismatchTypes": answer_mismatch_types,
        "baselineFreeAnswerMismatchTypes": baseline_free_answer_mismatch_types,
        "recursiveBaselineMismatchTypes": recursive_baseline_mismatch_types,
        "recursiveAnswerComplete": recursive_answer_complete,
        "evaluationMode": (
            "baseline_comparison_recursive_fallback"
            if (not baseline_free and expected_answer_by_type and not authorized_answer_by_type and recursive_answer_by_type)
            else ("baseline_free" if baseline_free else "baseline_comparison")
        ),
        "fallbackMethods": (
            ["recursive_vs_authoritative_answer", "registration_status_check", "ttl_path_hijack"]
            if baseline_free else []
        ),
        "authorityAnswerLayer": {
            "available": bool(authorized_answer_by_type),
            "traceAvailable": trace_available,
            "records": [
                {"rrtype": rrtype, "rrvalue": value}
                for rrtype, values in sorted(authorized_answer_by_type.items())
                for value in values
            ],
        },
        "registrationCheck": registration_check_evidence,
        "reverseDnsValidation": reverse_dns_validation_evidence,
        "multiProbeConsensus": multi_probe_consensus,
        "ttlPathHijack": ttl_path_hijack_evidence,
        "ednsErrors": extended_dns_errors,
        "reportChannels": report_channels,
        "rootMirrorInfo": root_mirror_info,
        "nsLayer": ns_layer_evidence,
    }
    if not authorized_answer_by_type and recursive_answer_by_type:
        fallback_methods = list(domain_answer_evidence.get("fallbackMethods") or [])
        if "recursive_answer_vs_baseline" not in fallback_methods:
            fallback_methods.append("recursive_answer_vs_baseline")
        domain_answer_evidence["fallbackMethods"] = fallback_methods
    if domain_answer_insufficient_reason:
        domain_answer_evidence["insufficientReason"] = domain_answer_insufficient_reason
    if registration_tampered:
        domain_answer_evidence["registrationTamperReasons"] = registration_check_evidence.get("reasons") or []

    failure_confirmation = (snapshot.flags or {}).get("failureConfirmation")
    failure_confirmation_confirmed = _failure_confirmation_allows_alert(failure_confirmation)
    primary_query_failed = _snapshot_primary_failed(snapshot)
    primary_root_failure_confirmed = bool(
        (primary_expected or baseline_free) and primary_query_failed and failure_confirmation_confirmed
    )
    root_probe_source = root_layer_evidence.get("source") == "rootServiceProbe"
    root_unreach_hit = bool(
        root_unreachable
        and (root_probe_source or primary_root_failure_confirmed)
    )
    tld_unreach_allowed = bool(tld_unreach_hit and (primary_expected or baseline_free))
    unreach_hit = bool(root_unreach_hit or tld_unreach_allowed)
    unreach_failure_layer = "root" if root_unreach_hit else ("tld" if tld_unreach_allowed else "")
    unreach_recovered = bool(
        (primary_expected or baseline_free)
        and primary_query_failed
        and snapshot.error_kind == "timeout"
        and not failure_confirmation_confirmed
    )
    unreach_insufficient = bool(
        primary_expected
        and primary_query_failed
        and failure_confirmation_confirmed
        and not baseline_insufficient
        and not root_evidence_evaluable
    )
    unreach_status = DnsRiskVerdictLatest.STATUS_SUSPICIOUS if unreach_hit else DnsRiskVerdictLatest.STATUS_NORMAL
    if unreach_failure_layer == "tld":
        unreach_summary = "根服务/TLD 服务网络不可达：多台 TLD 服务器探测失败"
    elif unreach_hit:
        unreach_summary = "根服务网络不可达：根跳多服务器探测失败"
    elif unreach_recovered:
        unreach_summary = "初次查询失败，复核重试已恢复，不判根服务不可达"
    elif unreach_insufficient:
        unreach_summary = "未发现根服务不可达（缺少根跳复核证据，不归因根服务）"
    else:
        unreach_summary = "未发现根服务或 TLD 服务不可达"
    unreach_evidence = {
        "expected": sorted(primary_expected),
        "evaluationMode": "baseline_free" if baseline_free else "baseline_comparison",
        "errorKind": snapshot.error_kind,
        "rcode": snapshot.rcode,
        "failureConfirmation": failure_confirmation,
        "primaryQueryFailed": primary_query_failed,
        "failureLayer": unreach_failure_layer,
        "rootLayer": root_layer_evidence,
        "tldAvailabilityLayer": tld_availability_evidence if tld_availability_evidence.get("available") else {},
        "rootMirrorInfo": (snapshot.flags or {}).get("rootMirrorInfo") if isinstance((snapshot.flags or {}).get("rootMirrorInfo"), dict) else {},
    }
    if unreach_insufficient:
        unreach_evidence["fallbackReason"] = root_layer_evidence.get("reason") or "insufficient_root_evidence"
    _evaluate_risk(
        snapshot,
        allowed_risks,
        "unreach",
        unreach_status,
        unreach_summary,
        unreach_evidence,
    )
    service_failure_kinds = {"servfail", "connection_refused"}
    service_failure_matches_baseline = snapshot.error_kind in service_failure_kinds
    if service_failure_matches_baseline:
        step_outcomes = (snapshot.flags or {}).get("stepOutcomes") or []
        if step_outcomes:
            failed_types = {
                str(step.get("record_type") or "").upper()
                for step in step_outcomes
                if isinstance(step, dict)
                and str(step.get("error_kind") or "").lower() in service_failure_kinds
            }
            if not failed_types:
                service_failure_matches_baseline = False
            elif expected_primary_types:
                service_failure_matches_baseline = bool(failed_types & expected_primary_types)
            else:
                service_failure_matches_baseline = bool(failed_types)
    root_no_service_hit = bool(
        (primary_expected or baseline_free)
        and root_no_service
        and (
            root_probe_source
            or (primary_root_failure_confirmed and service_failure_matches_baseline)
        )
    )
    tld_no_service_allowed = bool(tld_no_service_hit and (primary_expected or baseline_free))
    no_service_hit = bool(root_no_service_hit or tld_no_service_allowed)
    no_service_failure_layer = "root" if root_no_service_hit else ("tld" if tld_no_service_allowed else "")
    no_service_recovered = bool(
        (primary_expected or baseline_free)
        and snapshot.error_kind in service_failure_kinds
        and not failure_confirmation_confirmed
    )
    no_service_insufficient = bool(
        primary_expected
        and primary_query_failed
        and failure_confirmation_confirmed
        and not baseline_insufficient
        and not root_evidence_evaluable
    )
    no_service_status = DnsRiskVerdictLatest.STATUS_SUSPICIOUS if no_service_hit else DnsRiskVerdictLatest.STATUS_NORMAL
    if no_service_failure_layer == "tld":
        no_service_summary = "根服务/TLD 服务不可用：多台 TLD 服务器返回 SERVFAIL/连接被拒"
    elif no_service_hit:
        no_service_summary = "根服务不可用：根跳多服务器返回 SERVFAIL/连接被拒"
    elif no_service_recovered:
        no_service_summary = "初次 SERVFAIL/连接失败，复核重试已恢复，不判根服务不可用"
    elif no_service_insufficient:
        no_service_summary = "未发现根服务不可用（缺少根跳复核证据，不归因根服务）"
    else:
        no_service_summary = "未发现根服务或 TLD 服务不可用"
    no_service_evidence = {
        "expected": sorted(primary_expected),
        "expectedTypes": sorted(expected_primary_types),
        "evaluationMode": "baseline_free" if baseline_free else "baseline_comparison",
        "errorKind": snapshot.error_kind,
        "rcode": snapshot.rcode,
        "failureConfirmation": failure_confirmation,
        "primaryQueryFailed": primary_query_failed,
        "failureLayer": no_service_failure_layer,
        "rootLayer": root_layer_evidence,
        "tldAvailabilityLayer": tld_availability_evidence if tld_availability_evidence.get("available") else {},
        "rootMirrorInfo": (snapshot.flags or {}).get("rootMirrorInfo") if isinstance((snapshot.flags or {}).get("rootMirrorInfo"), dict) else {},
    }
    if no_service_insufficient:
        no_service_evidence["fallbackReason"] = root_layer_evidence.get("reason") or "insufficient_root_evidence"
    _evaluate_risk(
        snapshot,
        allowed_risks,
        "no_service",
        no_service_status,
        no_service_summary,
        no_service_evidence,
    )
    _evaluate_risk(
        snapshot,
        allowed_risks,
        "tld_deleted",
        tld_root_status if tld_deleted_hit or tld_root_status != DnsRiskVerdictLatest.STATUS_SUSPICIOUS else DnsRiskVerdictLatest.STATUS_NORMAL,
        tld_deleted_summary,
        tld_deleted_evidence,
    )
    _evaluate_risk(
        snapshot,
        allowed_risks,
        "tld_tampered",
        tld_root_status if tld_tampered_hit or tld_root_status != DnsRiskVerdictLatest.STATUS_SUSPICIOUS else DnsRiskVerdictLatest.STATUS_NORMAL,
        tld_tampered_summary,
        tld_tampered_evidence,
    )
    refused_candidate = bool(snapshot.rcode == "REFUSED")
    refused_confirmation = _result_confirmation_state(snapshot, "refused")
    refused_base_hit = bool(refused_candidate and failure_confirmation_confirmed and tld_mode == "refused")
    refused_conflict = bool(refused_base_hit and refused_confirmation.get("state") == "conflict")
    refused_hit = bool(refused_base_hit and not refused_conflict)
    refused_recovered = bool(refused_candidate and not failure_confirmation_confirmed)
    refused_insufficient = bool(
        (refused_candidate and failure_confirmation_confirmed and not tld_evidence_evaluable)
        or refused_conflict
    )
    refused_status = (
        DnsRiskVerdictLatest.STATUS_SUSPICIOUS if refused_hit else (
            DnsRiskVerdictLatest.STATUS_INSUFFICIENT_EVIDENCE if refused_insufficient else DnsRiskVerdictLatest.STATUS_NORMAL
        )
    )
    refused_summary = (
        "需复核并已确认：顶级域服务器拒绝服务，TLD 跳返回 REFUSED 且主查询确认失败"
        if refused_hit else (
            "多解析器对 REFUSED 结果不一致，暂无法确认顶级域拒绝服务"
            if refused_conflict else (
                "初次返回 REFUSED，复核重试已恢复，不判拒绝异常"
                if refused_recovered else (
                    "缺少 TLD 跳探测证据，无法判断是否为顶级域原因"
                    if refused_insufficient else "未发现顶级域拒绝查询异常"
                )
            )
        )
    )
    refused_evidence = {
        "rcode": snapshot.rcode,
        "failureConfirmation": failure_confirmation,
        "tldLayer": tld_layer_evidence,
        "resolverConfirmation": refused_confirmation,
    }
    if refused_insufficient:
        refused_evidence["insufficientReason"] = (
            "resolver_view_conflict"
            if refused_conflict
            else (tld_layer_evidence.get("reason") or "insufficient_tld_evidence")
        )
    _evaluate_risk(
        snapshot,
        allowed_risks,
        "refused",
        refused_status,
        refused_summary,
        refused_evidence,
    )
    empty_answer_candidate = bool(primary_expected and snapshot.rcode == "NOERROR" and not primary_observed)
    empty_answer_confirmation = _result_confirmation_state(snapshot, "empty_referral")
    empty_answer_base_hit = bool(empty_answer_candidate and tld_mode == "empty_referral")
    empty_answer_conflict = bool(empty_answer_base_hit and empty_answer_confirmation.get("state") == "conflict")
    empty_answer_hit = bool(empty_answer_base_hit and not empty_answer_conflict)
    empty_answer_insufficient = bool(
        (empty_answer_candidate and not baseline_insufficient and not tld_evidence_evaluable)
        or (empty_answer_conflict and not baseline_insufficient)
    )
    empty_answer_status = (
        DnsRiskVerdictLatest.STATUS_SUSPICIOUS if empty_answer_hit else (
            DnsRiskVerdictLatest.STATUS_INSUFFICIENT_EVIDENCE if empty_answer_insufficient else DnsRiskVerdictLatest.STATUS_NORMAL
        )
    )
    empty_answer_summary = (
        "需复核异常：顶级域空应答，TLD 跳无委派返回且主查询 ANSWER 为空"
        if empty_answer_hit else (
            "多解析器对空应答结果不一致，暂无法确认顶级域空应答"
            if empty_answer_conflict else (
                "缺少 TLD 跳探测证据，无法判断是否为顶级域原因"
                if empty_answer_insufficient else "未发现顶级域空应答异常"
            )
        )
    )
    empty_answer_evidence = {
        "expected": sorted(primary_expected),
        "observed": sorted(primary_observed),
        "rcode": snapshot.rcode,
        "tldLayer": tld_layer_evidence,
        "resolverConfirmation": empty_answer_confirmation,
    }
    if empty_answer_insufficient:
        empty_answer_evidence["insufficientReason"] = (
            "resolver_view_conflict"
            if empty_answer_conflict
            else (tld_layer_evidence.get("reason") or "insufficient_tld_evidence")
        )
    _evaluate_risk(
        snapshot,
        allowed_risks,
        "empty_answer",
        empty_answer_status,
        empty_answer_summary,
        empty_answer_evidence,
    )
    record_deletion_candidate = bool(record_deletion_hit)
    record_deletion_confirmation = _result_confirmation_state(snapshot, "nxdomain")
    record_deletion_base_hit = bool(record_deletion_candidate and tld_mode == "nxdomain")
    record_deletion_conflict = bool(
        record_deletion_base_hit and record_deletion_confirmation.get("state") == "conflict"
    )
    record_deletion_tld_hit = bool(record_deletion_base_hit and not record_deletion_conflict)
    record_deletion_insufficient = bool(
        (record_deletion_candidate and not baseline_insufficient and not tld_evidence_evaluable)
        or (record_deletion_conflict and not baseline_insufficient)
    )
    record_deletion_status = (
        DnsRiskVerdictLatest.STATUS_SUSPICIOUS if record_deletion_tld_hit else (
            DnsRiskVerdictLatest.STATUS_INSUFFICIENT_EVIDENCE if record_deletion_insufficient else DnsRiskVerdictLatest.STATUS_NORMAL
        )
    )
    record_deletion_summary = (
        "需复核异常：顶级域撤销，TLD 跳返回 NXDOMAIN 且基线 required 主记录整体缺失"
        if record_deletion_tld_hit else (
            "多解析器对 NXDOMAIN 结果不一致，暂无法确认顶级域撤销"
            if record_deletion_conflict else (
                "缺少 TLD 跳探测证据，无法判断是否为顶级域原因"
                if record_deletion_insufficient else "未发现顶级域撤销异常"
            )
        )
    )
    record_deletion_evidence = {
        "expected": sorted(primary_expected),
        "observed": sorted(primary_observed),
        "expectedFingerprints": [list(item) for item in sorted(expected_fingerprints)],
        "observedFingerprints": [list(item) for item in sorted(observed_fingerprints)],
        "rcode": snapshot.rcode,
        "tldLayer": tld_layer_evidence,
        "resolverConfirmation": record_deletion_confirmation,
    }
    if record_deletion_insufficient:
        record_deletion_evidence["insufficientReason"] = (
            "resolver_view_conflict"
            if record_deletion_conflict
            else (tld_layer_evidence.get("reason") or "insufficient_tld_evidence")
        )
    _evaluate_risk(
        snapshot,
        allowed_risks,
        "record_deletion",
        record_deletion_status,
        record_deletion_summary,
        record_deletion_evidence,
    )
    _evaluate_risk(
        snapshot,
        allowed_risks,
        "missing_record",
        DnsRiskVerdictLatest.STATUS_SUSPICIOUS if missing_record_hit else DnsRiskVerdictLatest.STATUS_NORMAL,
        missing_record_summary,
        missing_record_evidence,
    )
    _evaluate_risk(
        snapshot,
        allowed_risks,
        "record_value_drift",
        DnsRiskVerdictLatest.STATUS_SUSPICIOUS if record_value_drift_hit else DnsRiskVerdictLatest.STATUS_NORMAL,
        record_value_drift_summary,
        record_value_drift_evidence,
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
        ns_ip_status,
        ns_ip_summary,
        ns_ip_evidence,
    )
    _evaluate_risk(
        snapshot,
        allowed_risks,
        "ns_name_hijack",
        ns_name_status,
        ns_name_summary,
        ns_name_evidence,
    )
    _evaluate_risk(
        snapshot,
        allowed_risks,
        "domain_answer_hijack",
        domain_answer_status,
        domain_answer_summary,
        domain_answer_evidence,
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

    baseline_insufficient = bool(baseline_stale or baseline_missing)
    path_delegation_insufficient = bool(
        strict_external_delegation
        and not (delegation_ns_names or delegation_ns_glue)
        and not baseline_insufficient
    )
    baseline_dependent_risks = {
        "unreach",
        "no_service",
        "empty_answer",
        "record_deletion",
        "missing_record",
        "record_value_drift",
        "resolution_path_anomaly",
        "latency_distribution_anomaly",
        "route_path_anomaly",
        "ns_ip_hijack",
        "ns_name_hijack",
    }
    risk_scope = allowed_risks if allowed_risks is not None else list(baseline_dependent_risks)
    for risk_type in baseline_dependent_risks:
        if risk_type not in risk_scope:
            continue
        verdict = DnsRiskVerdictLatest.objects.filter(host=host, risk_type=risk_type).first()
        if not verdict or verdict.status != DnsRiskVerdictLatest.STATUS_NORMAL:
            continue
        reason = ""
        target_status = DnsRiskVerdictLatest.STATUS_INSUFFICIENT_BASELINE
        if baseline_insufficient:
            # 无可用基线时已走无基线兜底判定，不再把 normal 覆盖成基线不足。
            continue
        elif risk_type == "resolution_path_anomaly" and path_delegation_insufficient:
            reason = "delegation_baseline_missing"
        elif risk_type == "resolution_path_anomaly" and not resolution_path_evidence.get("resolutionTraceSummary"):
            reason = "missing_method_evidence"
            target_status = DnsRiskVerdictLatest.STATUS_INSUFFICIENT_EVIDENCE
        elif risk_type == "resolution_path_anomaly" and resolution_path_evidence.get("traceInsufficient"):
            reason = "trace_insufficient"
            target_status = DnsRiskVerdictLatest.STATUS_INSUFFICIENT_EVIDENCE
        elif risk_type in {"latency_distribution_anomaly", "route_path_anomaly"}:
            evidence_now = verdict.evidence or {}
            anomaly_reasons = set(evidence_now.get("anomalyReasons") or [])
            if "missing_method_evidence" in anomaly_reasons:
                reason = "missing_method_evidence"
                target_status = DnsRiskVerdictLatest.STATUS_INSUFFICIENT_EVIDENCE
            elif str(evidence_now.get("collectionStatus") or "") in {"failed", "insufficient"}:
                reason = "method_collection_failed"
                target_status = DnsRiskVerdictLatest.STATUS_INSUFFICIENT_EVIDENCE
            elif str(evidence_now.get("baselineStatus") or "") != "ready":
                reason = "method_baseline_insufficient"
        if not reason:
            continue
        evidence = dict(verdict.evidence or {})
        evidence["baselineInsufficient"] = target_status == DnsRiskVerdictLatest.STATUS_INSUFFICIENT_BASELINE
        evidence["insufficientReason"] = reason
        evidence["baselineInsufficientReason"] = reason
        summary = (
            "基线缺失、过期或样本不足，暂无法完成基线判定"
            if target_status == DnsRiskVerdictLatest.STATUS_INSUFFICIENT_BASELINE
            else "方法证据未采集/采集失败，暂无法完成判定"
        )
        DnsRiskVerdictLatest.objects.filter(pk=verdict.pk).update(
            status=target_status,
            summary_message=summary,
            evidence_text=json_dumps(evidence, {}),
            rule_version=str(getattr(settings, "DNSRISK_RULE_VERSION", "") or "")[:64],
            confidence_tier=get_risk_confidence_tier(risk_type),
            update_time=timezone.now(),
        )


def _extract_signature_from_dns_result(query_name, record_type, step_result):
    values = []
    for row in step_result.get("answer") or []:
        parsed = parse_rr_line(row)
        if not parsed:
            continue
        rrtype = str(parsed.get("rrtype") or "").upper()
        if rrtype not in {"A", "AAAA", "CNAME", "NS", "PTR"}:
            continue
        values.append(
            "%s:%s"
            % (
                rrtype,
                normalize_name(parsed["rrvalue"]) if parsed["value_kind"] == "domain" else parsed["rrvalue"].strip(),
            )
        )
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
        terminal_ip_sets = [
            frozenset(set(item["groups"].get("A", set())) | set(item["groups"].get("AAAA", set())))
            for item in normalized
        ]
        if any(terminal_ip_sets) and all(terminal_ip_sets):
            if len(set(terminal_ip_sets)) == 1:
                # 完整链最终落地 IP 一致时，前面的 CNAME 节点不同只是 CDN/GSLB 内部分配差异
                return False
        cname_sets = {
            tuple(sorted(item["groups"].get("CNAME", set())))
            for item in normalized
            if item["groups"].get("CNAME")
        }
        if len(cname_sets) > 1:
            cname_token_sets = [_ns_provider_tokens(names) for names in cname_sets]
            if cname_token_sets and all(cname_token_sets):
                common = set.intersection(*cname_token_sets)
                if common:
                    return False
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
        if len(ns_sets) <= 1:
            return False
        ns_token_sets = [_ns_provider_tokens(names) for names in ns_sets]
        if ns_token_sets and all(ns_token_sets):
            common = set.intersection(*ns_token_sets)
            if common:
                return False
        return True
    return len({json.dumps(item, ensure_ascii=False, sort_keys=True) for item in comparable}) > 1


def _snapshot_delegation_ns(snapshot):
    flags = snapshot.flags if snapshot and isinstance(getattr(snapshot, "flags", None), dict) else {}
    trace = flags.get("resolutionTrace") if isinstance(flags.get("resolutionTrace"), dict) else {}
    names = []
    for hop in _trace_hops(trace):
        if str(hop.get("role") or "") != "tld":
            continue
        names.extend(hop.get("ns") or [])
    return sorted(_normalize_dns_value_set(names))


def _find_material_resolver_divergence_keys(signatures, delegation_ns=None):
    if len(signatures or {}) < 2:
        return []
    query_keys = []
    for payload in signatures.values():
        for key in payload.keys():
            if key not in query_keys:
                query_keys.append(key)
    delegation_ns = sorted(_normalize_dns_value_set(delegation_ns or []))
    delegation_tokens = _ns_provider_tokens(delegation_ns) if delegation_ns else set()
    divergent_keys = []
    for query_key in query_keys:
        query_signatures = [payload.get(query_key) for payload in signatures.values() if payload.get(query_key) is not None]
        if len(query_signatures) < 2:
            continue
        if not _is_material_query_divergence(query_signatures):
            continue
        if delegation_tokens and str(query_key).endswith("/NS"):
            # 递归解析器返回的 NS 可能只是上级委派 NS 集合的不同子集（多服务商/缓存），
            # 只要各解析器的 NS 都落在权威委派集合内，不属于跨运营实体差异。
            ns_sets = []
            for item in query_signatures:
                groups = _resolver_signature_payload(item)["groups"]
                ns_sets.append(_ns_provider_tokens(groups.get("NS") or set()))
            if all(tokens and tokens <= delegation_tokens for tokens in ns_sets):
                continue
        divergent_keys.append(query_key)
    return divergent_keys


def probe_resolver_consensus(host, resolver_pool, timeout_seconds):
    from netprobe.services.executors import run_single_dns_query

    transport = str(getattr(settings, "DNSRISK_RESOLVER_TRANSPORT", "udp") or "udp").strip().lower()
    if transport not in {"udp", "tcp"}:
        transport = "udp"
    signatures = OrderedDict()
    errors = []
    unavailable_rcodes = {"TIMEOUT", "DNSERROR", "SERVFAIL", "REFUSED", "FORMERR", "AXFRERROR"}
    for resolver_ip in normalize_resolver_pool("", resolver_pool):
        resolver_signatures = OrderedDict()
        for probe in _build_resolver_consensus_plan(host):
            try:
                result = run_single_dns_query(
                    query_name=probe["query_name"],
                    record_type=probe["record_type"],
                    resolver_ip=resolver_ip,
                    timeout=timeout_seconds,
                    transport=transport,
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
            rcode = str(result.get("rcode") or "").upper()
            if result.get("error_kind") and not result.get("answer"):
                # 超时/连接失败/协议错误属于解析器不可用，不计入实质性分歧
                errors.append(
                    {
                        "resolver": resolver_ip,
                        "queryName": probe["query_name"],
                        "recordType": probe["record_type"],
                        "error": result.get("error_message") or result.get("error_kind"),
                        "rcode": rcode,
                    }
                )
                continue
            if rcode in unavailable_rcodes:
                errors.append(
                    {
                        "resolver": resolver_ip,
                        "queryName": probe["query_name"],
                        "recordType": probe["record_type"],
                        "error": result.get("error_message") or rcode,
                        "rcode": rcode,
                    }
                )
                continue
            signature = _extract_signature_from_dns_result(probe["query_name"], probe["record_type"], result)
            if probe["record_type"] == "NS" and not any(str(v).startswith("NS:") for v in (signature.get("values") or [])):
                # 部分解析器对畸形 CNAME@apex 只返回 CNAME、不返回 NS，属于解析器行为差异/无效样本，不作为分歧
                errors.append(
                    {
                        "resolver": resolver_ip,
                        "queryName": probe["query_name"],
                        "recordType": probe["record_type"],
                        "error": "no NS answer",
                        "rcode": rcode,
                    }
                )
                continue
            key = "%s/%s" % (probe["query_name"], probe["record_type"])
            resolver_signatures[key] = signature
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


def _resolve_resolver_consensus_probe():
    """定位真正要调用的跨解析器探测实现。

    真实实现是本模块的 probe_resolver_consensus，但历史调用点和测试会 patch
    dnsrisk.services._probe_resolver_consensus（services 里是转发函数），
    因此这里优先走 services 的同名函数，保证拆分后这些 patch 依然生效。
    """
    services_module = sys.modules.get("dnsrisk.services")
    probe = getattr(services_module, "_probe_resolver_consensus", None)
    if callable(probe):
        return probe
    return probe_resolver_consensus


def evaluate_resolver_divergence(snapshot, resolver_pool, timeout_seconds=3, allowed_risks=None):
    if allowed_risks is not None and "resolver_divergence" not in allowed_risks:
        return None
    if not snapshot or not snapshot.host_id:
        return None
    normalized_pool = normalize_resolver_pool(snapshot.resolver_ip, resolver_pool)
    if len(normalized_pool) < 2:
        return None
    consensus = _resolve_resolver_consensus_probe()(snapshot.host, normalized_pool, timeout_seconds)
    divergent_keys = _find_material_resolver_divergence_keys(
        consensus.get("signatures") or {},
        delegation_ns=_snapshot_delegation_ns(snapshot),
    )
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


def _is_ns_host(host):
    role_notes = str(host.notes or "").lower()
    fqdn = normalize_name(host.fqdn)
    zone_domain = normalize_name(host.domain.domain)
    first_label = fqdn.split(".", 1)[0]
    return "role=ns_host" in role_notes or role_notes.startswith("ns host") or (
        fqdn != zone_domain and first_label.startswith("ns")
    )
