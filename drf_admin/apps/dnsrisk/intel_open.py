# -*- coding: utf-8 -*-
"""开放情报接口(Open Intel API)服务层.

面向第三方情报平台(开源平台)统一输出 DNS 风险感知结果:
- 同步增量拉取: intel_verdicts_payload (GET intel/verdicts)
- 异步全量导出: create_intel_export_job + run_intel_export_job_sync (POST intel/export-jobs)
- 结果回传: 任务轮询后下载结果文件, 或创建任务时携带 callback_url 由后台主动回调
认证: 请求头 X-Intel-Key (或 Authorization: Bearer), key 来源见 settings.INTEL_OPEN_API_KEYS / INTEL_OPEN_API_KEY_FILE
"""
import csv
import hashlib
import hmac
import io
import json
import os

from django.conf import settings
from django.db.models import Q
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from dnsrisk.models import DnsRiskVerdictLatest, DnsTrustDomain, IntelExportJob
from dnsrisk.risk_rules import CORE_RISK_GROUPS, RISK_SEVERITY, build_method_catalog
from dnsrisk.services import (
    STABLE_BATCH_RISKS,
    get_method_code_by_risk,
    get_method_label_by_code,
    get_risk_confidence_label,
    get_risk_confidence_tier,
)

INTEL_EXPORT_FORMATS = (
    IntelExportJob.FORMAT_JSON,
    IntelExportJob.FORMAT_NDJSON,
    IntelExportJob.FORMAT_CSV,
)
# 判定数据默认只输出线上资产；靶场数据需显式传 environment=lab，environment=all 输出全部
INTEL_ENVIRONMENTS = (DnsTrustDomain.ENV_PROD, DnsTrustDomain.ENV_LAB, "all")

_CSV_FIELDS = (
    ("id", "id"),
    ("fqdn", "fqdn"),
    ("domain", "domain"),
    ("environment", "environment"),
    ("riskType", "risk_type"),
    ("status", "status"),
    ("severity", "severity"),
    ("confidenceTier", "confidence_tier"),
    ("confidenceLabel", "confidence_label"),
    ("methodCode", "method_code"),
    ("methodLabel", "method_label"),
    ("summaryMessage", "summary_message"),
    ("detectedAt", "detected_at"),
    ("snapshotId", "snapshot_id"),
    ("updatedAt", "updated_at"),
    ("evidence", "evidence"),
)


# 风险类型对外元数据；label 为正式名称，shortLabel 用于列表/筛选项等紧凑展示。
CORE_RISK_TYPE_META = {
    "unreach": {
        "label": "根服务器网络不可达",
        "shortLabel": "解析服务不可达",
        "description": "根服务器网络不可达，解析链路最上游出现网络故障",
    },
    "no_service": {
        "label": "根服务器服务不可用",
        "shortLabel": "解析服务不可用",
        "description": "根服务器可访问但 DNS 服务返回异常",
    },
    "tld_deleted": {
        "label": "根区顶级域被删除",
        "shortLabel": "顶级域被删除",
        "description": "根区中该顶级域的委派被删除/缺失",
    },
    "tld_tampered": {
        "label": "根区顶级域被篡改",
        "shortLabel": "顶级域被篡改",
        "description": "根区中该顶级域的委派 NS/Glue 被篡改",
    },
    "ns_name_hijack": {
        "label": "重要域服务器篡改 NS 记录名",
        "shortLabel": "NS 名称劫持",
        "description": "重要域服务器篡改 NS 记录名",
    },
    "ns_ip_hijack": {
        "label": "重要域服务器篡改 NS 地址",
        "shortLabel": "NS 地址劫持",
        "description": "重要域服务器篡改 NS 地址",
    },
    "domain_answer_hijack": {
        "label": "重要域名权威应答内容/注册信息被篡改",
        "shortLabel": "应答内容/注册信息篡改",
        "description": "重要域名权威应答记录或注册信息与基线不一致",
    },
}

VERDICT_STATUS_META = [
    {
        "code": DnsRiskVerdictLatest.STATUS_NORMAL,
        "label": "正常",
        "color": "green",
        "isRisk": False,
        "description": "本次未命中风险",
    },
    {
        "code": DnsRiskVerdictLatest.STATUS_SUSPICIOUS,
        "label": "异常",
        "color": "red",
        "isRisk": True,
        "description": "命中风险，需要关注或人工复核",
    },
    {
        "code": DnsRiskVerdictLatest.STATUS_INSUFFICIENT_BASELINE,
        "label": "基线不足",
        "color": "orange",
        "isRisk": False,
        "description": "没有当前出口的有效基线，无法判断",
    },
    {
        "code": DnsRiskVerdictLatest.STATUS_INSUFFICIENT_EVIDENCE,
        "label": "证据不足",
        "color": "orange",
        "isRisk": False,
        "description": "关键探测证据缺失或结果冲突，无法判断",
    },
    {
        "code": DnsRiskVerdictLatest.STATUS_ERROR,
        "label": "错误",
        "color": "orange",
        "isRisk": False,
        "description": "探测/环境/任务错误",
    },
]

SEVERITY_META = [
    {"code": "critical", "label": "严重", "color": "red"},
    {"code": "high", "label": "高危", "color": "red"},
    {"code": "medium", "label": "中危", "color": "orange"},
    {"code": "low", "label": "低危", "color": "blue"},
    {"code": "info", "label": "提示", "color": "gray"},
]

TASK_STATUS_META = [
    {"code": "pending", "label": "待执行", "color": "gray"},
    {"code": "running", "label": "执行中", "color": "blue"},
    {"code": "completed", "label": "已完成", "color": "green"},
    {"code": "failed", "label": "失败", "color": "red"},
]

EXPORT_STATUS_META = [
    {"code": "pending", "label": "待执行", "color": "gray"},
    {"code": "running", "label": "执行中", "color": "blue"},
    {"code": "completed", "label": "已完成", "color": "green"},
    {"code": "failed", "label": "失败", "color": "red"},
]

EXPORT_FORMAT_META = [
    {"code": IntelExportJob.FORMAT_JSON, "label": "JSON", "hint": "保留完整数据结构"},
    {"code": IntelExportJob.FORMAT_NDJSON, "label": "NDJSON", "hint": "逐行处理大批量记录"},
    {"code": IntelExportJob.FORMAT_CSV, "label": "CSV", "hint": "使用表格软件查看"},
]

ENVIRONMENT_META = [
    {"code": DnsTrustDomain.ENV_PROD, "label": "生产环境"},
    {"code": DnsTrustDomain.ENV_LAB, "label": "实验环境"},
    {"code": "all", "label": "全部环境"},
]

CONFIDENCE_TIER_META = [
    {"code": "high_confidence", "label": "高置信异常", "color": "red"},
    {"code": "review_required", "label": "需复核异常", "color": "orange"},
]


def build_intel_metadata_payload():
    """返回风险/状态/严重级别/方法等元数据，供第三方平台动态渲染筛选与标签。"""
    group_by_risk = {}
    risk_groups = []
    for group in CORE_RISK_GROUPS:
        risk_groups.append(
            {
                "code": group.get("code"),
                "label": group.get("label"),
                "shortLabel": group.get("shortLabel"),
                "riskTypes": list(group.get("riskTypes") or []),
            }
        )
        for risk_type in group.get("riskTypes") or []:
            group_by_risk[risk_type] = group

    severity_labels = {item["code"]: item["label"] for item in SEVERITY_META}
    risk_types = []
    for risk_type in STABLE_BATCH_RISKS:
        meta = CORE_RISK_TYPE_META.get(risk_type) or {}
        group = group_by_risk.get(risk_type) or {}
        method_code = get_method_code_by_risk(risk_type)
        severity = RISK_SEVERITY.get(risk_type, "")
        confidence_tier = get_risk_confidence_tier(risk_type)
        risk_types.append(
            {
                "code": risk_type,
                "label": meta.get("label") or risk_type,
                "shortLabel": meta.get("shortLabel") or meta.get("label") or risk_type,
                "description": meta.get("description") or "",
                "groupCode": group.get("code") or "",
                "groupLabel": group.get("label") or "",
                "groupShortLabel": group.get("shortLabel") or "",
                "severity": severity,
                "severityLabel": severity_labels.get(severity, severity),
                "confidenceTier": confidence_tier,
                "confidenceLabel": get_risk_confidence_label(risk_type),
                "methodCode": method_code,
                "methodLabel": get_method_label_by_code(method_code),
            }
        )

    target_statuses = [{"code": "pending", "label": "待检测", "color": "gray", "isRisk": False, "description": "尚未检测"}]
    target_statuses.extend(dict(item) for item in VERDICT_STATUS_META)
    method_catalog = build_method_catalog()
    verdict_filters = [
        {
            "param": "environment",
            "aliases": ["environment", "env"],
            "label": "环境",
            "type": "enum",
            "options": [dict(item) for item in ENVIRONMENT_META],
        },
        {
            "param": "riskGroup",
            "aliases": ["riskGroup", "risk_group"],
            "label": "风险分组",
            "type": "enum",
            "options": [
                {"code": item["code"], "label": item["label"], "shortLabel": item["shortLabel"]}
                for item in risk_groups
            ],
        },
        {
            "param": "riskType",
            "aliases": ["riskType", "risk_type"],
            "label": "风险类型",
            "type": "enum",
            "options": [
                {"code": item["code"], "label": item["label"], "shortLabel": item["shortLabel"]}
                for item in risk_types
            ],
        },
        {
            "param": "status",
            "aliases": ["status"],
            "label": "判定状态",
            "type": "enum",
            "options": [
                {"code": item["code"], "label": item["label"], "color": item.get("color", "")}
                for item in VERDICT_STATUS_META
            ],
        },
        {
            "param": "severity",
            "aliases": ["severity"],
            "label": "严重级别",
            "type": "enum",
            "options": [dict(item) for item in SEVERITY_META],
        },
        {
            "param": "confidenceTier",
            "aliases": ["confidenceTier", "confidence_tier"],
            "label": "置信级别",
            "type": "enum",
            "options": [dict(item) for item in CONFIDENCE_TIER_META],
        },
        {
            "param": "methodCode",
            "aliases": ["methodCode", "method_code"],
            "label": "检测方法",
            "type": "enum",
            "options": [
                {
                    "code": item.get("code"),
                    "label": item.get("label"),
                    "riskTypes": list(item.get("riskTypes") or []),
                }
                for item in method_catalog
            ],
        },
        {"param": "keyword", "aliases": ["keyword"], "label": "域名关键词", "type": "string"},
        {"param": "fqdn", "aliases": ["fqdn", "host", "domain"], "label": "精确 FQDN", "type": "string"},
        {"param": "updatedSince", "aliases": ["updatedSince", "updated_since"], "label": "更新时间起", "type": "datetime"},
        {"param": "updatedUntil", "aliases": ["updatedUntil", "updated_until"], "label": "更新时间止", "type": "datetime"},
        {"param": "page", "aliases": ["page"], "label": "页码", "type": "integer"},
        {"param": "page_size", "aliases": ["page_size"], "label": "每页条数", "type": "integer"},
    ]

    return {
        "apiVersion": "v1",
        "ruleVersion": str(getattr(settings, "DNSRISK_RULE_VERSION", "") or ""),
        "generatedAt": timezone.now().isoformat(),
        "riskScope": {
            "categories": risk_groups,
            "riskTypes": list(STABLE_BATCH_RISKS),
        },
        "riskGroups": risk_groups,
        "riskTypes": risk_types,
        "statuses": [dict(item) for item in VERDICT_STATUS_META],
        "severities": [dict(item) for item in SEVERITY_META],
        "confidenceTiers": [dict(item) for item in CONFIDENCE_TIER_META],
        "environments": [dict(item) for item in ENVIRONMENT_META],
        "methods": method_catalog,
        "verdictFilters": verdict_filters,
        "taskStatuses": [dict(item) for item in TASK_STATUS_META],
        "targetStatuses": target_statuses,
        "exportStatuses": [dict(item) for item in EXPORT_STATUS_META],
        "exportFormats": [dict(item) for item in EXPORT_FORMAT_META],
    }


def _iso(value):
    return value.isoformat() if value else None


def get_intel_api_keys():
    keys = [str(item).strip() for item in (getattr(settings, "INTEL_OPEN_API_KEYS", None) or []) if str(item).strip()]
    if keys:
        return keys
    key_file = getattr(settings, "INTEL_OPEN_API_KEY_FILE", "")
    if key_file and os.path.isfile(key_file):
        with open(key_file, "r", encoding="utf-8") as handle:
            return [line.strip() for line in handle if line.strip()]
    return []


def intel_api_key_ok(request):
    provided = request.headers.get("X-Intel-Key", "").strip()
    if not provided:
        auth_header = request.headers.get("Authorization", "").strip()
        if auth_header.lower().startswith("bearer "):
            provided = auth_header[7:].strip()
    if not provided:
        provided = (request.query_params.get("api_key") or "").strip()
    if not provided:
        return False
    keys = get_intel_api_keys()
    if not keys:
        return False
    return any(hmac.compare_digest(provided.encode("utf-8"), str(key).encode("utf-8")) for key in keys)


def build_intel_verdict_record(verdict):
    host = verdict.host
    domain = host.domain
    method_code = get_method_code_by_risk(verdict.risk_type)
    # 严重级别和置信档位只对"可疑"判定有意义：正常判定不带，避免把"未发现异常"显示成高危
    suspicious = verdict.status == DnsRiskVerdictLatest.STATUS_SUSPICIOUS
    return {
        "id": verdict.id,
        "fqdn": host.fqdn,
        "domain": domain.domain,
        "environment": domain.environment,
        "riskType": verdict.risk_type,
        "status": verdict.status,
        "severity": (verdict.severity or "") if suspicious else "",
        "confidenceTier": get_risk_confidence_tier(verdict.risk_type) if suspicious else "",
        "confidenceLabel": get_risk_confidence_label(verdict.risk_type) if suspicious else "",
        "methodCode": method_code,
        "methodLabel": get_method_label_by_code(method_code),
        "summaryMessage": verdict.summary_message or "",
        "detectedAt": _iso(verdict.detected_at),
        "snapshotId": verdict.snapshot_id,
        "evidence": verdict.evidence,
        "updatedAt": _iso(verdict.update_time),
    }


def parse_updated_since(raw):
    if not raw:
        return None
    parsed = parse_datetime(str(raw).strip())
    if parsed is None:
        return None
    if settings.USE_TZ and timezone.is_naive(parsed):
        from datetime import timezone as dt_timezone

        parsed = timezone.make_aware(parsed, dt_timezone.utc)
    if not settings.USE_TZ and timezone.is_aware(parsed):
        parsed = timezone.localtime(parsed).replace(tzinfo=None)
    return parsed


def normalize_intel_environment(raw):
    value = str(raw or "").strip().lower()
    if not value:
        return DnsTrustDomain.ENV_PROD
    if value not in INTEL_ENVIRONMENTS:
        raise ValueError("environment 仅支持 prod/lab/all")
    return value


def _camel_case(key):
    head, *rest = key.split("_")
    return head + "".join(part.title() for part in rest)


def normalize_intel_filters(raw):
    raw = raw or {}
    filters = {}
    updated_since = parse_updated_since(raw.get("updated_since") or raw.get("updatedSince") or "")
    if updated_since:
        filters["updated_since"] = updated_since
    updated_until = parse_updated_since(raw.get("updated_until") or raw.get("updatedUntil") or "")
    if updated_until:
        filters["updated_until"] = updated_until
    filters["environment"] = normalize_intel_environment(
        raw.get("environment") if raw.get("environment") is not None else raw.get("env")
    )
    for key in ("risk_type", "risk_group", "status", "severity", "confidence_tier", "method_code", "keyword"):
        # 同时接受下划线和驼峰两种写法，第三方平台传的是 riskType
        value = str(raw.get(key) or raw.get(_camel_case(key)) or "").strip()
        if value:
            filters[key] = value
    fqdn_value = str(raw.get("fqdn") or raw.get("host") or raw.get("domain") or "").strip().lower().rstrip(".")
    if fqdn_value:
        filters["fqdn"] = fqdn_value
    return filters


def serialize_filters(filters):
    return {
        "updatedSince": _iso(filters.get("updated_since")) or "",
        "updatedUntil": _iso(filters.get("updated_until")) or "",
        "environment": filters.get("environment") or "all",
        "riskType": filters.get("risk_type", ""),
        "riskGroup": filters.get("risk_group", ""),
        "status": filters.get("status", ""),
        "severity": filters.get("severity", ""),
        "confidenceTier": filters.get("confidence_tier", ""),
        "methodCode": filters.get("method_code", ""),
        "keyword": filters.get("keyword", ""),
        "fqdn": filters.get("fqdn", ""),
    }


def _risk_types_for_group(group_code):
    normalized = str(group_code or "").strip()
    for group in CORE_RISK_GROUPS:
        if str(group.get("code") or "") == normalized:
            return list(group.get("riskTypes") or [])
    return []


def _risk_types_for_confidence_tier(tier):
    normalized = str(tier or "").strip()
    if not normalized:
        return []
    return [risk_type for risk_type in STABLE_BATCH_RISKS if get_risk_confidence_tier(risk_type) == normalized]


def _risk_types_for_method(method_code):
    normalized = str(method_code or "").strip()
    if not normalized:
        return []
    for item in build_method_catalog():
        if str(item.get("code") or "") == normalized:
            return [risk_type for risk_type in item.get("riskTypes") or [] if risk_type in STABLE_BATCH_RISKS]
    return []


def _method_code_for_risk(risk_type):
    return get_method_code_by_risk(risk_type)


def intel_verdict_queryset(filters=None):
    filters = filters or {}
    queryset = DnsRiskVerdictLatest.objects.select_related("host", "host__domain").filter(risk_type__in=STABLE_BATCH_RISKS).order_by("-update_time", "-id")
    environment = str(filters.get("environment") or "").strip().lower()
    if environment and environment != "all":
        queryset = queryset.filter(host__domain__environment=environment)
    if filters.get("updated_since"):
        queryset = queryset.filter(update_time__gte=filters["updated_since"])
    if filters.get("updated_until"):
        queryset = queryset.filter(update_time__lte=filters["updated_until"])
    if filters.get("risk_type"):
        queryset = queryset.filter(risk_type=filters["risk_type"])
    if filters.get("risk_group"):
        group_risks = _risk_types_for_group(filters["risk_group"])
        queryset = queryset.filter(risk_type__in=group_risks) if group_risks else queryset.none()
    if filters.get("method_code"):
        method_risks = _risk_types_for_method(filters["method_code"])
        queryset = queryset.filter(risk_type__in=method_risks) if method_risks else queryset.none()
    if filters.get("confidence_tier"):
        tier_risks = _risk_types_for_confidence_tier(filters["confidence_tier"])
        queryset = (
            queryset.filter(risk_type__in=tier_risks, status=DnsRiskVerdictLatest.STATUS_SUSPICIOUS)
            if tier_risks
            else queryset.none()
        )
    if filters.get("status"):
        queryset = queryset.filter(status=filters["status"])
    if filters.get("severity"):
        # 严重级别只对"可疑"判定输出（见 build_intel_verdict_record），按它筛选时也只认可疑判定
        queryset = queryset.filter(severity=filters["severity"], status=DnsRiskVerdictLatest.STATUS_SUSPICIOUS)
    if filters.get("fqdn"):
        queryset = queryset.filter(host__fqdn__iexact=filters["fqdn"])
    if filters.get("keyword"):
        queryset = queryset.filter(
            Q(host__fqdn__icontains=filters["keyword"]) | Q(host__domain__domain__icontains=filters["keyword"])
        )
    return queryset


def build_intel_verdict_report(filters=None):
    """构建对外情报接口的完整分析报告：方法目录 + 解析质量 + 流量异常 + 被动测量汇总。"""
    filters = filters or {}
    environment = str(filters.get("environment") or "prod").strip().lower()
    environment_arg = None if environment == "all" else environment
    fqdn = str(filters.get("fqdn") or "").strip().lower() or None
    window_hours = 24
    method_catalog = build_method_catalog()
    try:
        from netprobe.services.advanced import (
            build_passive_measurement_report,
            detect_dns_traffic_anomalies,
            evaluate_dns_service_quality,
        )

        dns_service_quality = evaluate_dns_service_quality(
            environment=environment_arg, window_hours=window_hours, fqdn=fqdn
        )
        dns_traffic_anomalies = detect_dns_traffic_anomalies(
            environment=environment_arg, window_hours=window_hours, fqdn=fqdn
        )
        passive_measurement = build_passive_measurement_report(
            {"window": "24h", "keyword": fqdn or "", "page": 1, "size": 20}
        )
    except Exception as exc:  # noqa: BLE001
        dns_service_quality = {"available": False, "message": str(exc)[:200], "resolvers": []}
        dns_traffic_anomalies = {"available": False, "message": str(exc)[:200], "anomalies": []}
        passive_measurement = {"available": False, "message": str(exc)[:200]}
    return {
        "generatedAt": timezone.now().isoformat(),
        "environment": environment,
        "fqdn": fqdn or "",
        "windowHours": window_hours,
        "riskScope": {
            "categories": [
                {
                    "code": group.get("code"),
                    "label": group.get("label"),
                    "shortLabel": group.get("shortLabel"),
                    "riskTypes": list(group.get("riskTypes") or []),
                }
                for group in CORE_RISK_GROUPS
            ],
            "riskTypes": list(STABLE_BATCH_RISKS),
        },
        "methodCatalog": method_catalog,
        "dnsServiceQuality": dns_service_quality,
        "dnsTrafficAnomalies": dns_traffic_anomalies,
        "passiveMeasurement": passive_measurement,
    }


def _intel_scan_task_records(fqdn):
    """把一次性检测任务的最新完成结果转成与 intel/verdicts 一致的风险记录。"""
    from dnsrisk.models import IntelScanTask, IntelScanTaskDomain

    row = (
        IntelScanTaskDomain.objects.select_related("task")
        .filter(task__status=IntelScanTask.STATUS_COMPLETED, fqdn__iexact=fqdn)
        .exclude(status=IntelScanTaskDomain.STATUS_PENDING)
        .order_by("-task__finished_at", "-task_id", "-id")
        .first()
    )
    if row is None:
        return []
    evidence = IntelScanTaskDomain.loads(row.evidence_text, {})
    verdict_items = evidence.get("verdicts") if isinstance(evidence, dict) else None
    records = []
    if isinstance(verdict_items, list):
        for index, item in enumerate(verdict_items):
            if not isinstance(item, dict):
                continue
            risk_type = str(item.get("riskType") or "").strip()
            if risk_type not in STABLE_BATCH_RISKS:
                continue
            status = str(item.get("status") or "").strip() or row.status
            suspicious = status == DnsRiskVerdictLatest.STATUS_SUSPICIOUS
            method_code = str(item.get("methodCode") or get_method_code_by_risk(risk_type) or "")
            records.append(
                {
                    "id": -(row.id * 100 + index + 1),
                    "fqdn": row.fqdn,
                    "domain": row.domain,
                    # 一次性检测任务针对公网域名执行，按 prod 对外提供；environment=lab 时不混入
                    "environment": DnsTrustDomain.ENV_PROD,
                    "riskType": risk_type,
                    "status": status,
                    "severity": (str(item.get("severity") or "") if suspicious else ""),
                    "confidenceTier": (str(item.get("confidenceTier") or "") if suspicious else ""),
                    "confidenceLabel": (str(item.get("confidenceLabel") or "") if suspicious else ""),
                    "methodCode": method_code,
                    "methodLabel": str(item.get("methodLabel") or get_method_label_by_code(method_code) or ""),
                    "summaryMessage": str(item.get("summary") or item.get("summaryMessage") or row.summary_message or ""),
                    "detectedAt": item.get("detectedAt") or _iso(row.update_time),
                    "snapshotId": item.get("snapshotId"),
                    "evidence": item.get("evidence") if isinstance(item.get("evidence"), dict) else {},
                    "updatedAt": _iso(row.update_time),
                    "source": "scan_task",
                    "taskId": row.task_id,
                }
            )
    if not records and row.status == DnsRiskVerdictLatest.STATUS_SUSPICIOUS:
        risk_types = [
            str(item).strip()
            for item in (IntelScanTaskDomain.loads(row.risk_types_text, []) or [])
            if str(item).strip() in STABLE_BATCH_RISKS
        ]
        for index, risk_type in enumerate(risk_types):
            method_code = str(get_method_code_by_risk(risk_type) or "")
            records.append(
                {
                    "id": -(row.id * 100 + index + 1),
                    "fqdn": row.fqdn,
                    "domain": row.domain,
                    "environment": DnsTrustDomain.ENV_PROD,
                    "riskType": risk_type,
                    "status": DnsRiskVerdictLatest.STATUS_SUSPICIOUS,
                    "severity": row.severity or "",
                    "confidenceTier": get_risk_confidence_tier(risk_type),
                    "confidenceLabel": get_risk_confidence_label(risk_type),
                    "methodCode": method_code,
                    "methodLabel": get_method_label_by_code(method_code),
                    "summaryMessage": row.summary_message or "",
                    "detectedAt": _iso(row.update_time),
                    "snapshotId": None,
                    "evidence": {},
                    "updatedAt": _iso(row.update_time),
                    "source": "scan_task",
                    "taskId": row.task_id,
                }
            )
    return records


def _intel_record_sort_key(record):
    return (str(record.get("updatedAt") or record.get("detectedAt") or ""), int(record.get("id") or 0))


def _filter_intel_records(records, filters):
    risk_type = str(filters.get("risk_type") or "")
    risk_group = str(filters.get("risk_group") or "")
    status = str(filters.get("status") or "")
    severity = str(filters.get("severity") or "")
    confidence_tier = str(filters.get("confidence_tier") or "")
    method_code = str(filters.get("method_code") or "")
    keyword = str(filters.get("keyword") or "").strip().lower()
    updated_since = filters.get("updated_since")
    updated_until = filters.get("updated_until")
    group_risks = set(_risk_types_for_group(risk_group)) if risk_group else set()
    tier_risks = set(_risk_types_for_confidence_tier(confidence_tier)) if confidence_tier else set()
    method_risks = set(_risk_types_for_method(method_code)) if method_code else set()
    filtered = []
    for record in records:
        current_risk = str(record.get("riskType") or "")
        if risk_type and current_risk != risk_type:
            continue
        if risk_group and current_risk not in group_risks:
            continue
        if status and record.get("status") != status:
            continue
        if severity and (
            record.get("severity") != severity or record.get("status") != DnsRiskVerdictLatest.STATUS_SUSPICIOUS
        ):
            continue
        if confidence_tier:
            record_tier = record.get("confidenceTier") or get_risk_confidence_tier(current_risk)
            if (
                record.get("status") != DnsRiskVerdictLatest.STATUS_SUSPICIOUS
                or current_risk not in tier_risks
                or record_tier != confidence_tier
            ):
                continue
        if method_code:
            record_method = record.get("methodCode") or _method_code_for_risk(current_risk)
            if current_risk not in method_risks or record_method != method_code:
                continue
        if keyword:
            haystack = ("%s %s" % (record.get("fqdn") or "", record.get("domain") or "")).lower()
            if keyword not in haystack:
                continue
        if updated_since or updated_until:
            parsed = parse_updated_since(record.get("updatedAt") or record.get("detectedAt") or "")
            if parsed is None:
                continue
            if updated_since and parsed < updated_since:
                continue
            if updated_until and parsed > updated_until:
                continue
        filtered.append(record)
    return filtered


def _exact_fqdn_intel_records(filters):
    """精确 fqdn 查询：合并持续监测判定与最新一次一次性检测任务结果。"""
    fqdn = filters.get("fqdn")
    environment = str(filters.get("environment") or DnsTrustDomain.ENV_PROD).strip().lower()
    persistent = [
        build_intel_verdict_record(item)
        for item in intel_verdict_queryset({"environment": environment, "fqdn": fqdn})
    ]
    records = list(persistent)
    if environment in (DnsTrustDomain.ENV_PROD, "all"):
        records.extend(_intel_scan_task_records(fqdn))
    # 同一 fqdn + riskType 只保留最新一条（扫描任务新结果覆盖旧的持续监测结论）
    latest_by_risk = {}
    for record in records:
        key = str(record.get("riskType") or "")
        current = latest_by_risk.get(key)
        if current is None or _intel_record_sort_key(record) >= _intel_record_sort_key(current):
            latest_by_risk[key] = record
    merged = _filter_intel_records(list(latest_by_risk.values()), filters)
    merged.sort(key=_intel_record_sort_key, reverse=True)
    return merged


def intel_verdicts_payload(filters=None, page=1, page_size=200):
    filters = filters or {}
    # 游标必须在查询之前确定：若在查询之后取 now()，查询期间发生的更新既不在本次结果里，
    # 又因为 update_time < serverTime 被下一次 updatedSince 跳过，造成永久漏报。
    server_time = timezone.now()
    page = max(int(page or 1), 1)
    page_size = min(max(int(page_size or 200), 1), 1000)
    if filters.get("fqdn"):
        records = _exact_fqdn_intel_records(filters)
        total = len(records)
        offset = (page - 1) * page_size
        rows = records[offset : offset + page_size]
    else:
        queryset = intel_verdict_queryset(filters)
        total = queryset.count()
        offset = (page - 1) * page_size
        rows = [build_intel_verdict_record(item) for item in queryset[offset : offset + page_size]]
    return {
        "results": rows,
        "total": total,
        "page": page,
        "pageSize": page_size,
        "totalPages": (total + page_size - 1) // page_size if total else 0,
        "serverTime": server_time.isoformat(),
        "filters": serialize_filters(filters),
        "report": build_intel_verdict_report(filters),
    }


def serialize_intel_export_job(job):
    completed = job.status == IntelExportJob.STATUS_COMPLETED
    return {
        "id": job.id,
        "format": job.format_code,
        "status": job.status,
        "filters": job.filters_data,
        "totalRecords": job.total_records,
        "resultFile": job.result_file,
        "resultSha256": job.result_sha256,
        "downloadPath": "api/netprobe/dns-trust/intel/export-jobs/%s/download" % job.id if completed else "",
        "callbackUrl": job.callback_url,
        "callbackStatus": job.callback_status,
        "errorMessage": job.error_message,
        "createdAt": _iso(job.create_time),
        "startedAt": _iso(job.started_at),
        "finishedAt": _iso(job.finished_at),
    }


def create_intel_export_job(data):
    format_code = str(data.get("format") or IntelExportJob.FORMAT_JSON).strip().lower()
    if format_code not in INTEL_EXPORT_FORMATS:
        raise ValueError("format 仅支持 json/ndjson/csv")
    callback_url = str(data.get("callback_url") or data.get("callbackUrl") or "").strip()
    if callback_url and not callback_url.lower().startswith(("http://", "https://")):
        raise ValueError("callback_url 必须是 http(s) 地址")
    filters = normalize_intel_filters(data or {})
    job = IntelExportJob.objects.create(
        format_code=format_code,
        filters=IntelExportJob.dumps(filters, {}),
        callback_url=callback_url,
    )
    from dnsrisk.tasks import run_intel_export_job

    run_intel_export_job.delay(job.id)
    return job


def intel_export_dir():
    export_dir = getattr(settings, "INTEL_EXPORT_DIR", "") or os.path.join(settings.MEDIA_ROOT, "intel_exports")
    os.makedirs(export_dir, exist_ok=True)
    return export_dir


def run_intel_export_job_sync(job_id):
    job = IntelExportJob.objects.filter(pk=job_id).first()
    if not job or job.status == IntelExportJob.STATUS_COMPLETED:
        return job
    job.status = IntelExportJob.STATUS_RUNNING
    job.started_at = timezone.now()
    job.error_message = ""
    job.save(update_fields=["status", "started_at", "error_message", "update_time"])
    try:
        filters = job.filters_data
        format_code = job.format_code
        file_name = "intel_export_%s_%s.%s" % (job.id, timezone.now().strftime("%Y%m%d%H%M%S"), format_code)
        file_path = os.path.join(intel_export_dir(), file_name)
        queryset = intel_verdict_queryset(filters)
        total = 0
        export_report = build_intel_verdict_report(filters) if format_code == IntelExportJob.FORMAT_JSON else None
        with open(file_path, "wb") as handle:
            if format_code == IntelExportJob.FORMAT_CSV:
                writer = csv.writer(io.TextIOWrapper(handle, encoding="utf-8-sig", newline=""))
                writer.writerow([header for _, header in _CSV_FIELDS])
                for verdict in queryset.iterator(chunk_size=500):
                    record = build_intel_verdict_record(verdict)
                    writer.writerow(
                        [
                            json.dumps(record.get(key), ensure_ascii=False) if key == "evidence" else _csv_cell(record.get(key))
                            for key, _ in _CSV_FIELDS
                        ]
                    )
                    total += 1
                writer.flush()
            else:
                if format_code == IntelExportJob.FORMAT_JSON:
                    handle.write(
                        (
                            '{"dataSource": "drf_admin-dnsrisk", "generatedAt": "%s", "filters": %s, "results": ['
                            % (
                                timezone.now().isoformat(),
                                json.dumps(serialize_filters(filters), ensure_ascii=False),
                            )
                        ).encode("utf-8")
                    )
                first = True
                for verdict in queryset.iterator(chunk_size=500):
                    record = build_intel_verdict_record(verdict)
                    line = json.dumps(record, ensure_ascii=False, default=str)
                    if format_code == IntelExportJob.FORMAT_JSON:
                        handle.write((("" if first else ",") + line).encode("utf-8"))
                    else:
                        handle.write((line + "\n").encode("utf-8"))
                    first = False
                    total += 1
                if format_code == IntelExportJob.FORMAT_JSON:
                    handle.write(
                        (
                            '], "total": %d, "report": %s}'
                            % (total, json.dumps(export_report, ensure_ascii=False, default=str))
                        ).encode("utf-8")
                    )
            handle.flush()
        digest = hashlib.sha256()
        with open(file_path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
        job.result_file = file_name
        job.total_records = total
        job.result_sha256 = digest.hexdigest()
        job.status = IntelExportJob.STATUS_COMPLETED
        job.finished_at = timezone.now()
        job.save(update_fields=["result_file", "total_records", "result_sha256", "status", "finished_at", "update_time"])
    except Exception as exc:  # noqa: BLE001
        job.status = IntelExportJob.STATUS_FAILED
        job.error_message = str(exc)[:2000]
        job.finished_at = timezone.now()
        job.save(update_fields=["status", "error_message", "finished_at", "update_time"])
    if job.status == IntelExportJob.STATUS_COMPLETED and job.callback_url:
        post_intel_export_callback(job)
    return job


def _csv_cell(value):
    return "" if value is None else value


def post_intel_export_callback(job):
    payload = {
        "event": "intel.export.completed",
        "jobId": job.id,
        "status": job.status,
        "format": job.format_code,
        "totalRecords": job.total_records,
        "resultFile": job.result_file,
        "resultSha256": job.result_sha256,
        "downloadPath": "api/netprobe/dns-trust/intel/export-jobs/%s/download" % job.id,
        "finishedAt": _iso(job.finished_at),
    }
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json", "X-Intel-Event": "intel.export.completed"}
    keys = get_intel_api_keys()
    if keys:
        signature = hmac.new(keys[0].encode("utf-8"), body, hashlib.sha256).hexdigest()
        headers["X-Intel-Signature"] = "sha256=" + signature
    try:
        import requests

        response = requests.post(job.callback_url, data=body, headers=headers, timeout=10)
        job.callback_status = ("ok (http %s)" % response.status_code) if response.status_code < 300 else "http_%s" % response.status_code
    except Exception as exc:  # noqa: BLE001
        job.callback_status = ("error: %s" % exc)[:200]
    job.save(update_fields=["callback_status", "update_time"])
