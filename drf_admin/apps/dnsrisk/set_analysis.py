import json
from collections import Counter, defaultdict
from datetime import timedelta

from django.core.cache import cache
from django.db import connections
from django.db.utils import ConnectionDoesNotExist, OperationalError, ProgrammingError
from django.utils import timezone

from dnsrisk.models import DnsBatchScanResult, DnsTrustDomain
from dnsrisk.services import RISK_ORDER, RISK_SEVERITY, STABLE_BATCH_RISKS, get_method_code_by_risk, get_method_label_by_code, get_risk_confidence_label


WINDOW_HOURS = {"1h": 1, "24h": 24, "7d": 24 * 7}
SUPPORTED_OPERATIONS = {"union", "intersection", "difference", "complement"}
DEFAULT_SAMPLE_LIMIT = 20
DEFAULT_ROW_LIMIT = 200
DEFAULT_PAGE_SIZE = 20
MAX_PAGE_SIZE = 100
SUPPORTED_SOURCES = {"active", "passive", "both"}
PASSIVE_ALERTS_DB_ALIAS = "passive_alerts"
PASSIVE_ALERTS_TABLE = "passive_raw_alerts"
CACHE_TTL_SECONDS = 60

RISK_LABELS = {
    "unreach": "DNS 服务不可达",
    "no_service": "DNS 服务异常",
    "tld_deleted": "顶级域被删除",
    "tld_tampered": "顶级域被篡改",
    "refused": "DNS 查询被拒绝",
    "empty_answer": "DNS 空应答",
    "record_deletion": "关键记录缺失",
    "resolution_path_anomaly": "解析路径异常",
    "latency_distribution_anomaly": "延迟分布异常",
    "route_path_anomaly": "路由路径异常",
    "ns_ip_hijack": "NS IP 异常",
    "ns_name_hijack": "NS 名称异常",
    "domain_answer_hijack": "应答内容/注册信息篡改",
    "resolver_divergence": "跨解析器结果差异",
    "wildcard_poisoning": "泛解析异常",
    "dns_rebind": "DNS Rebind",
    "axfr_exposed": "AXFR 暴露",
}

PASSIVE_ALERT_LABELS = {
    "gtld error": "被动 GTLD 异常",
    "abroad cn error": "被动境外 CN 异常",
    "ip hijack": "被动 IP 劫持",
    "ns hijack": "被动 NS 劫持",
}


def _risk_sort_key(risk_type):
    try:
        return (0, RISK_ORDER.index(risk_type))
    except ValueError:
        return (1, str(risk_type or ""))


def _normalize_window(window_code):
    return window_code if window_code in WINDOW_HOURS else "24h"


def _normalize_operation(operation):
    return operation if operation in SUPPORTED_OPERATIONS else "union"


def _normalize_sources(sources):
    value = str(sources or "").strip().lower()
    return value if value in SUPPORTED_SOURCES else "active"


def _parse_risk_types(values):
    normalized = []
    seen = set()
    for value in values or []:
        current = str(value or "").strip()
        if current and current not in seen:
            seen.add(current)
            normalized.append(current)
    return normalized


def _parse_set_codes(values):
    normalized = []
    seen = set()
    for value in values or []:
        current = str(value or "").strip()
        if not current:
            continue
        if ":" not in current:
            current = "active:%s" % current
        source, code = current.split(":", 1)
        source = source.strip().lower()
        code = code.strip()
        if source not in {"active", "passive"} or not code:
            continue
        set_code = "%s:%s" % (source, code)
        if set_code not in seen:
            seen.add(set_code)
            normalized.append(set_code)
    return normalized


def _normalize_element_value(value, fallback=""):
    value = str(value or "").strip().rstrip(".").lower()
    return value or fallback


def _time_bounds(window_code, start=None, end=None):
    end_value = end or timezone.now()
    start_value = start or (end_value - timedelta(hours=WINDOW_HOURS[_normalize_window(window_code)]))
    return start_value.replace(tzinfo=None), end_value.replace(tzinfo=None)


def _build_queryset(environment, window_code, job_id, start=None, end=None):
    queryset = DnsBatchScanResult.objects.select_related("job", "domain", "host", "snapshot").filter(
        job__environment=environment
    )
    if job_id:
        queryset = queryset.filter(job_id=job_id)
    else:
        start_value, end_value = _time_bounds(window_code, start=start, end=end)
        queryset = queryset.filter(create_time__gte=start_value, create_time__lte=end_value)
    return queryset.order_by("-create_time", "-id")


def _element_key(row):
    evidence = row.evidence
    snapshot = row.snapshot
    value = (
        (row.host.fqdn if row.host_id and row.host else "")
        or str(evidence.get("fqdn") or "")
        or (snapshot.fqdn if snapshot else "")
        or str(evidence.get("hostFqdn") or "")
        or str(evidence.get("target") or "")
    )
    return _normalize_element_value(value, "scan-result-%s" % row.id)


def _domain_label(row):
    evidence = row.evidence
    snapshot = row.snapshot
    return (
        (row.domain.domain if row.domain_id and row.domain else "")
        or (snapshot.zone_domain if snapshot else "")
        or str(evidence.get("zoneDomain") or evidence.get("zone_domain") or "")
    )


def _row_payload(row, key):
    evidence = row.evidence
    risk_types = [item for item in (row.risk_types or []) if item in STABLE_BATCH_RISKS]
    method_codes = list(evidence.get("methodCodes") or [])
    if not method_codes:
        method_codes = [get_method_code_by_risk(item) for item in risk_types if get_method_code_by_risk(item)]
    method_codes = sorted({item for item in method_codes if item})
    method_labels = list(evidence.get("methodLabels") or [])
    if not method_labels:
        method_labels = [get_method_label_by_code(item) or item for item in method_codes]
    return {
        "key": key,
        "fqdn": key if not key.startswith("scan-result-") else "",
        "domain": _domain_label(row),
        "sources": ["active"],
        "sourceLabels": ["主动检测"],
        "riskTypes": risk_types,
        "riskLabels": [RISK_LABELS.get(item, item) for item in risk_types],
        "methodCodes": method_codes,
        "methodLabels": method_labels,
        "passiveAlertTypes": [],
        "passiveAlertLabels": [],
        "passiveServerIps": [],
        "passiveAlertCount": 0,
        "severity": row.severity or "",
        "confidenceLabels": [get_risk_confidence_label(item) for item in risk_types if get_risk_confidence_label(item)],
        "status": row.status,
        "rcode": row.rcode or "",
        "errorKind": row.error_kind or "",
        "summary": row.summary_message or "",
        "scanJobId": row.job_id,
        "scanJobStatus": row.job.status if row.job_id and row.job else "",
        "detectedAt": row.create_time.isoformat() if row.create_time else "",
        "drilldownUrl": "/network-probe/dns-trust/scans?jobId=%s&keyword=%s" % (row.job_id, key),
    }


def _set_label(set_code):
    if set_code.startswith("active:"):
        value = set_code.split(":", 1)[1]
        return RISK_LABELS.get(value, value)
    if set_code.startswith("passive:"):
        value = set_code.split(":", 1)[1]
        return PASSIVE_ALERT_LABELS.get(value, value)
    return set_code


def _set_sort_key(set_code):
    if set_code.startswith("active:"):
        return (0, _risk_sort_key(set_code.split(":", 1)[1]))
    return (1, _set_label(set_code))


def _choose_default_risk_types(risk_to_keys):
    ranked = sorted(
        risk_to_keys.keys(),
        key=lambda item: (-len(risk_to_keys[item]), _risk_sort_key(item)),
    )
    return ranked[:3]


def _choose_default_set_codes(set_to_keys):
    ranked = sorted(
        set_to_keys.keys(),
        key=lambda item: (-len(set_to_keys[item]), _set_sort_key(item)),
    )
    return ranked[:3]


def _sample_rows(keys, element_rows, limit=DEFAULT_SAMPLE_LIMIT):
    return [element_rows[key] for key in sorted(keys)[:limit] if key in element_rows]


def _ordered_rows(keys, element_rows):
    rows = [element_rows[key] for key in keys if key in element_rows]
    rows.sort(key=lambda item: (item.get("detectedAt") or "", item.get("fqdn") or item.get("key") or ""), reverse=True)
    return rows


def _operation_expression(operation, risk_types):
    labels = [_set_label(item) for item in risk_types]
    if operation == "union":
        return " ∪ ".join(labels)
    if operation == "intersection":
        return " ∩ ".join(labels)
    if operation == "difference":
        if not labels:
            return ""
        return labels[0] if len(labels) == 1 else "%s - (%s)" % (labels[0], " ∪ ".join(labels[1:]))
    if operation == "complement":
        return "全集 - (%s)" % " ∪ ".join(labels)
    return ""


def _operation_payload(operation, risk_types, keys, element_rows):
    return {
        "code": operation,
        "label": {
            "union": "并集",
            "intersection": "交集",
            "difference": "差集",
            "complement": "补集",
        }.get(operation, operation),
        "expression": _operation_expression(operation, risk_types),
        "count": len(keys),
        "samples": _sample_rows(keys, element_rows),
    }


def _build_operation_keys(universe_keys, selected_risk_types, risk_to_keys):
    selected_sets = [set(risk_to_keys.get(risk_type, set())) for risk_type in selected_risk_types]
    if not selected_sets:
        empty = set()
        return {"union": empty, "intersection": empty, "difference": empty, "complement": set(universe_keys)}

    union_keys = set().union(*selected_sets)
    intersection_keys = set(selected_sets[0])
    for item in selected_sets[1:]:
        intersection_keys &= item
    difference_keys = set(selected_sets[0])
    if len(selected_sets) > 1:
        difference_keys -= set().union(*selected_sets[1:])

    return {
        "union": union_keys,
        "intersection": intersection_keys,
        "difference": difference_keys,
        "complement": set(universe_keys) - union_keys,
    }


def _build_matrix(universe_keys, selected_risk_types, risk_to_keys, element_rows):
    if not selected_risk_types:
        return []

    combo_keys = defaultdict(set)
    for key in universe_keys:
        combo = tuple(risk_type for risk_type in selected_risk_types if key in risk_to_keys.get(risk_type, set()))
        if combo:
            combo_keys[combo].add(key)

    rows = []
    for combo, keys in combo_keys.items():
        rows.append(
            {
                "key": "|".join(combo),
                "riskTypes": list(combo),
                "label": " ∩ ".join(_set_label(item) for item in combo),
                "count": len(keys),
                "samples": _sample_rows(keys, element_rows),
            }
        )
    rows.sort(key=lambda item: (-item["count"], len(item["riskTypes"]), item["label"]))
    return rows


def _merge_element_row(element_rows, key, payload):
    existing = element_rows.get(key)
    if not existing:
        element_rows[key] = payload
        return
    existing_time = existing.get("detectedAt") or ""
    payload_time = payload.get("detectedAt") or ""
    if payload_time > existing_time:
        existing["detectedAt"] = payload_time
        existing["summary"] = payload.get("summary") or existing.get("summary") or ""
        existing["drilldownUrl"] = payload.get("drilldownUrl") or existing.get("drilldownUrl") or ""
    existing["sources"] = sorted(set(existing.get("sources") or []) | set(payload.get("sources") or []))
    existing["sourceLabels"] = ["主动检测" if item == "active" else "被动检测" for item in existing["sources"]]
    for field in ("riskTypes", "riskLabels", "confidenceLabels", "passiveAlertTypes", "passiveAlertLabels", "passiveServerIps"):
        current = list(existing.get(field) or [])
        for item in payload.get(field) or []:
            if item and item not in current:
                current.append(item)
        existing[field] = current
    existing["passiveAlertCount"] = int(existing.get("passiveAlertCount") or 0) + int(payload.get("passiveAlertCount") or 0)
    if not existing.get("domain") and payload.get("domain"):
        existing["domain"] = payload["domain"]
    if not existing.get("fqdn") and payload.get("fqdn"):
        existing["fqdn"] = payload["fqdn"]


def _load_passive_sets(window_code, start=None, end=None):
    start_value, end_value = _time_bounds(window_code, start=start, end=end)
    try:
        connection = connections[PASSIVE_ALERTS_DB_ALIAS]
    except ConnectionDoesNotExist:
        return {"available": False, "sets": defaultdict(set), "rows": {}, "counter": Counter(), "universe": set()}

    sql = (
        "SELECT alert_type AS alertType, "
        "JSON_UNQUOTE(JSON_EXTRACT(raw_content, '$.data.querydomain')) AS queryDomain, "
        "COUNT(*) AS alertCount, "
        "MAX(create_time) AS latestTime, "
        "GROUP_CONCAT(DISTINCT JSON_UNQUOTE(JSON_EXTRACT(raw_content, '$.data.serverip')) ORDER BY JSON_UNQUOTE(JSON_EXTRACT(raw_content, '$.data.serverip')) SEPARATOR ',') AS serverIps "
        f"FROM {PASSIVE_ALERTS_TABLE} "
        "WHERE create_time >= %s AND create_time <= %s "
        "AND JSON_VALID(raw_content) = 1 "
        "AND alert_type IS NOT NULL AND alert_type <> '' "
        "AND JSON_UNQUOTE(JSON_EXTRACT(raw_content, '$.data.querydomain')) IS NOT NULL "
        "AND JSON_UNQUOTE(JSON_EXTRACT(raw_content, '$.data.querydomain')) <> '' "
        "GROUP BY alert_type, queryDomain"
    )
    passive_sets = defaultdict(set)
    element_rows = {}
    universe = set()
    counter = Counter()
    try:
        with connection.cursor() as cursor:
            cursor.execute(sql, [start_value, end_value])
            columns = [column[0] for column in cursor.description]
            rows = [dict(zip(columns, row)) for row in cursor.fetchall()]
    except (OperationalError, ProgrammingError):
        return {"available": False, "sets": defaultdict(set), "rows": {}, "counter": Counter(), "universe": set()}

    for row in rows:
        alert_type = str(row.get("alertType") or "").strip()
        key = _normalize_element_value(row.get("queryDomain"))
        if not alert_type or not key:
            continue
        set_code = "passive:%s" % alert_type
        server_ips = [item for item in str(row.get("serverIps") or "").split(",") if item][:5]
        alert_count = int(row.get("alertCount") or 0)
        universe.add(key)
        passive_sets[set_code].add(key)
        counter[set_code] += 1
        payload = {
            "key": key,
            "fqdn": key,
            "domain": ".".join(key.split(".")[-2:]) if "." in key else key,
            "sources": ["passive"],
            "sourceLabels": ["被动检测"],
            "riskTypes": [],
            "riskLabels": [],
            "passiveAlertTypes": [alert_type],
            "passiveAlertLabels": [PASSIVE_ALERT_LABELS.get(alert_type, alert_type)],
            "passiveServerIps": server_ips,
            "passiveAlertCount": alert_count,
            "severity": "high" if "hijack" in alert_type else "medium",
            "confidenceLabels": [],
            "status": "passive_alert",
            "rcode": "",
            "errorKind": "",
            "summary": "%s 命中 %s 次" % (PASSIVE_ALERT_LABELS.get(alert_type, alert_type), alert_count),
            "scanJobId": None,
            "scanJobStatus": "",
            "detectedAt": row.get("latestTime").isoformat() if row.get("latestTime") else "",
            "drilldownUrl": "/network-probe/passive-alerts?keyword=%s&alert_type=%s" % (key, alert_type),
        }
        _merge_element_row(element_rows, key, payload)

    return {"available": True, "sets": passive_sets, "rows": element_rows, "counter": counter, "universe": universe}


def build_dns_set_analysis(
    environment=DnsTrustDomain.ENV_PROD,
    window_code="24h",
    job_id=None,
    risk_types=None,
    set_codes=None,
    operation="union",
    sources="active",
    start=None,
    end=None,
    sample_limit=DEFAULT_SAMPLE_LIMIT,
    row_limit=DEFAULT_ROW_LIMIT,
    page=1,
    page_size=DEFAULT_PAGE_SIZE,
):
    normalized_window = _normalize_window(window_code)
    normalized_operation = _normalize_operation(operation)
    normalized_sources = _normalize_sources(sources)
    normalized_risk_types = _parse_risk_types(risk_types)
    normalized_set_codes = _parse_set_codes(set_codes) or ["active:%s" % item for item in normalized_risk_types]
    sample_limit = max(1, min(int(sample_limit or DEFAULT_SAMPLE_LIMIT), 100))
    row_limit = max(1, min(int(row_limit or DEFAULT_ROW_LIMIT), 1000))
    page = max(1, int(page or 1))
    page_size = max(1, min(int(page_size or DEFAULT_PAGE_SIZE), MAX_PAGE_SIZE))

    cache_key = None
    if normalized_sources != "active":
        cache_key = "dns_set_analysis:%s" % json.dumps(
            {
                "environment": environment or DnsTrustDomain.ENV_PROD,
                "window": normalized_window,
                "job_id": job_id,
                "set_codes": normalized_set_codes,
                "operation": normalized_operation,
                "sources": normalized_sources,
                "start": start.isoformat() if hasattr(start, "isoformat") else str(start or ""),
                "end": end.isoformat() if hasattr(end, "isoformat") else str(end or ""),
                "sample_limit": sample_limit,
                "row_limit": row_limit,
                "page": page,
                "page_size": page_size,
            },
            sort_keys=True,
        )
        cached = cache.get(cache_key)
        if cached:
            return cached

    universe_keys = set()
    set_to_keys = defaultdict(set)
    element_rows = {}
    element_risks = defaultdict(set)
    available_counter = Counter()
    active_universe = set()
    passive_universe = set()

    if normalized_sources in {"active", "both"}:
        queryset = _build_queryset(environment or DnsTrustDomain.ENV_PROD, normalized_window, job_id, start=start, end=end)
        for row in queryset:
            key = _element_key(row)
            universe_keys.add(key)
            active_universe.add(key)
            payload = _row_payload(row, key)
            _merge_element_row(element_rows, key, payload)
            for risk_type in row.risk_types or []:
                if risk_type not in STABLE_BATCH_RISKS:
                    continue
                set_to_keys["active:%s" % risk_type].add(key)
                element_risks[key].add(risk_type)

    if normalized_sources in {"passive", "both"}:
        passive_payload = _load_passive_sets(normalized_window, start=start, end=end)
        passive_universe = passive_payload["universe"]
        if normalized_sources == "passive":
            universe_keys = set(passive_universe)
            set_to_keys = defaultdict(set)
            element_rows = {}
            element_risks = defaultdict(set)
        else:
            universe_keys |= passive_universe
        for set_code, keys in passive_payload["sets"].items():
            set_to_keys[set_code].update(keys)
        for key, payload in passive_payload["rows"].items():
            _merge_element_row(element_rows, key, payload)

    if normalized_sources == "active":
        allowed_prefixes = ("active:",)
    elif normalized_sources == "passive":
        allowed_prefixes = ("passive:",)
    else:
        allowed_prefixes = ("active:", "passive:")

    set_to_keys = defaultdict(set, {key: value for key, value in set_to_keys.items() if key.startswith(allowed_prefixes)})

    for set_code, keys in set_to_keys.items():
        available_counter[set_code] = len(keys)

    for key, risks in element_risks.items():
        if key in element_rows:
            ordered_risks = sorted(risks, key=_risk_sort_key)
            element_rows[key]["riskTypes"] = ordered_risks
            element_rows[key]["riskLabels"] = [RISK_LABELS.get(item, item) for item in ordered_risks]
            element_rows[key]["confidenceLabels"] = [
                get_risk_confidence_label(item) for item in ordered_risks if get_risk_confidence_label(item)
            ]

    if not normalized_set_codes:
        normalized_set_codes = _choose_default_set_codes(set_to_keys)
    normalized_set_codes = [item for item in normalized_set_codes if item.startswith(allowed_prefixes)]

    operation_keys = _build_operation_keys(universe_keys, normalized_set_codes, set_to_keys)
    selected_keys = operation_keys[normalized_operation]

    sets = [
        {
            "code": set_code,
            "label": _set_label(set_code),
            "source": set_code.split(":", 1)[0],
            "severity": RISK_SEVERITY.get(set_code.split(":", 1)[1], "") if set_code.startswith("active:") else "",
            "confidenceLabel": get_risk_confidence_label(set_code.split(":", 1)[1]) if set_code.startswith("active:") else "被动告警",
            "count": len(set_to_keys.get(set_code, set())),
            "samples": _sample_rows(set_to_keys.get(set_code, set()), element_rows, sample_limit),
        }
        for set_code in normalized_set_codes
    ]

    operations = {
        code: _operation_payload(code, normalized_set_codes, keys, element_rows)
        for code, keys in operation_keys.items()
    }

    ordered_selected_rows = _ordered_rows(selected_keys, element_rows)
    total_rows = len(ordered_selected_rows)
    total_pages = (total_rows + page_size - 1) // page_size if total_rows else 0
    page = min(page, total_pages or 1)
    offset = (page - 1) * page_size
    rows = ordered_selected_rows[offset : offset + page_size]

    result = {
        "filters": {
            "environment": environment or DnsTrustDomain.ENV_PROD,
            "window": normalized_window,
            "jobId": int(job_id) if job_id else None,
            "riskTypes": [item.split(":", 1)[1] for item in normalized_set_codes if item.startswith("active:")],
            "setCodes": normalized_set_codes,
            "operation": normalized_operation,
            "sources": normalized_sources,
            "start": start.isoformat() if hasattr(start, "isoformat") else "",
            "end": end.isoformat() if hasattr(end, "isoformat") else "",
            "page": page,
            "pageSize": page_size,
        },
        "sourceSummary": {
            "activeCount": len(active_universe),
            "passiveCount": len(passive_universe),
            "overlapCount": len(active_universe & passive_universe),
        },
        "universeCount": len(universe_keys),
        "selectedOperation": operations[normalized_operation],
        "sets": sets,
        "operations": operations,
        "matrix": _build_matrix(universe_keys, normalized_set_codes, set_to_keys, element_rows),
        "rows": rows,
        "rowLimit": row_limit,
        "pagination": {
            "page": page,
            "pageSize": page_size,
            "total": total_rows,
            "totalPages": total_pages,
        },
        "riskTypeOptions": [
            {
                "code": set_code,
                "label": _set_label(set_code),
                "count": available_counter[set_code],
                "severity": RISK_SEVERITY.get(set_code.split(":", 1)[1], "") if set_code.startswith("active:") else "",
                "source": set_code.split(":", 1)[0],
            }
            for set_code in sorted(available_counter.keys(), key=lambda item: (-available_counter[item], _set_sort_key(item)))
        ],
        "setOptions": [
            {
                "source": source,
                "label": "主动检测" if source == "active" else "被动检测",
                "options": [
                    {
                        "code": set_code,
                        "label": _set_label(set_code),
                        "count": available_counter[set_code],
                        "severity": RISK_SEVERITY.get(set_code.split(":", 1)[1], "") if set_code.startswith("active:") else "",
                    }
                    for set_code in sorted(
                        [item for item in available_counter.keys() if item.startswith("%s:" % source)],
                        key=lambda item: (-available_counter[item], _set_sort_key(item)),
                    )
                ],
            }
            for source in ("active", "passive")
        ],
        "operationOptions": [
            {"code": "union", "label": "并集"},
            {"code": "intersection", "label": "交集"},
            {"code": "difference", "label": "差集"},
            {"code": "complement", "label": "补集"},
        ],
    }
    if cache_key:
        cache.set(cache_key, result, CACHE_TTL_SECONDS)
    return result
