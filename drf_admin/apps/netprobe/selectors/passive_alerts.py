import json
from datetime import timedelta

from django.db import connections
from django.db.utils import ConnectionDoesNotExist, OperationalError, ProgrammingError
from django.utils import timezone
from rest_framework.exceptions import ValidationError


PASSIVE_ALERTS_DB_ALIAS = "passive_alerts"
PASSIVE_ALERTS_TABLE = "passive_raw_alerts"
ALERT_TYPE_LABELS = {
    "gtld error": "GTLD 异常",
    "abroad cn error": "境外 CN 异常",
    "ip hijack": "IP 劫持",
    "ns hijack": "NS 劫持",
}
WINDOW_DELTAS = {
    "1h": timedelta(hours=1),
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
}

PUBLIC_PRESET_PASSIVE_ALERTS = [
    {
        "id": 9001001,
        "alertType": "gtld error",
        "alertTypeLabel": ALERT_TYPE_LABELS["gtld error"],
        "queryDomain": "critical-pay.demo.example",
        "serverIp": "198.51.100.53",
        "queryType": "A",
        "rcode": "SERVFAIL",
        "comments": "境外节点访问 GTLD 链路异常，建议进入案例1主动核实。",
    },
    {
        "id": 9001002,
        "alertType": "abroad cn error",
        "alertTypeLabel": ALERT_TYPE_LABELS["abroad cn error"],
        "queryDomain": "cdn-edge.demo.example",
        "serverIp": "203.0.113.53",
        "queryType": "A",
        "rcode": "TIMEOUT",
        "comments": "跨区域解析失败，辅助案例1形成局部路径异常判断。",
    },
    {
        "id": 9002001,
        "alertType": "ip hijack",
        "alertTypeLabel": ALERT_TYPE_LABELS["ip hijack"],
        "queryDomain": "sso.demo.example",
        "serverIp": "192.0.2.53",
        "queryType": "A",
        "rcode": "NOERROR",
        "comments": "A 记录疑似导向非授权地址，建议进入案例2解析链核实。",
    },
    {
        "id": 9002002,
        "alertType": "ns hijack",
        "alertTypeLabel": ALERT_TYPE_LABELS["ns hijack"],
        "queryDomain": "finance.demo.example",
        "serverIp": "192.0.2.54",
        "queryType": "NS",
        "rcode": "NOERROR",
        "comments": "NS 委派疑似偏离基线，辅助案例2综合研判。",
    },
]


def _dictfetchall(cursor):
    columns = [col[0] for col in cursor.description]
    return [dict(zip(columns, row)) for row in cursor.fetchall()]


def _dictfetchone(cursor):
    columns = [col[0] for col in cursor.description]
    row = cursor.fetchone()
    if not row:
        return {}
    return dict(zip(columns, row))


def _format_datetime(value):
    if not value:
        return None
    return value.isoformat() if hasattr(value, "isoformat") else str(value)


def _alert_type_label(value):
    if not value:
        return "未分类"
    return ALERT_TYPE_LABELS.get(value, value)


def _window_bounds(filters):
    end = filters.get("end") or timezone.now()
    start = filters.get("start")
    if not start:
        start = end - WINDOW_DELTAS.get(filters.get("window") or "24h", WINDOW_DELTAS["24h"])
    return start.replace(tzinfo=None), end.replace(tzinfo=None)


def _base_where(filters):
    start, end = _window_bounds(filters)
    clauses = ["create_time >= %s", "create_time <= %s"]
    params = [start, end]
    alert_type = filters.get("alert_type")
    keyword = filters.get("keyword")
    if alert_type:
        clauses.append("alert_type = %s")
        params.append(alert_type)
    if keyword:
        like_value = "%%%s%%" % keyword
        clauses.append(
            "("
            "JSON_UNQUOTE(JSON_EXTRACT(raw_content, '$.data.querydomain')) LIKE %s "
            "OR JSON_UNQUOTE(JSON_EXTRACT(raw_content, '$.data.serverip')) LIKE %s "
            "OR alert_type LIKE %s"
            ")"
        )
        params.extend([like_value, like_value, like_value])
    return " WHERE " + " AND ".join(clauses), params, start, end


def _granularity(start, end):
    if end - start <= timedelta(days=2):
        return "%Y-%m-%d %H:00", "hour"
    return "%Y-%m-%d", "day"


def _run_query(cursor, sql, params=None):
    cursor.execute(sql, params or [])
    return _dictfetchall(cursor)


def _run_scalar(cursor, sql, params=None, key="value"):
    cursor.execute(sql, params or [])
    row = _dictfetchone(cursor)
    return row.get(key)


def _parse_raw_content(raw_content):
    if not raw_content:
        return {}, False
    try:
        parsed = json.loads(raw_content)
    except (TypeError, ValueError):
        return {}, False
    return parsed if isinstance(parsed, dict) else {}, True


def _row_payload(row):
    raw_payload, raw_valid = _parse_raw_content(row.get("raw_content"))
    data = raw_payload.get("data") if isinstance(raw_payload.get("data"), dict) else {}
    alert_type = row.get("alert_type") or raw_payload.get("type") or ""
    querydomain = data.get("querydomain") or ""
    serverip = data.get("serverip") or ""
    querytype = data.get("querytype")
    rcode = data.get("rcode")
    comments = data.get("comments") or ""
    return {
        "id": row.get("id"),
        "alertType": alert_type,
        "alertTypeLabel": _alert_type_label(alert_type),
        "createTime": _format_datetime(row.get("create_time")),
        "eventTime": raw_payload.get("time") or "",
        "queryDomain": querydomain,
        "serverIp": serverip,
        "queryType": str(querytype) if querytype is not None else "",
        "rcode": str(rcode) if rcode is not None else "",
        "comments": comments,
        "rawValid": raw_valid,
        "rawContent": row.get("raw_content") or "",
    }


def _public_preset_alerts_overview(filters):
    now = timezone.now().replace(microsecond=0)
    page = filters.get("page") or 1
    size = filters.get("size") or 20
    rows = []
    for index, item in enumerate(PUBLIC_PRESET_PASSIVE_ALERTS):
        event_time = now - timedelta(minutes=index * 7)
        raw_content = json.dumps(
            {
                "type": item["alertType"],
                "time": event_time.isoformat(),
                "data": {
                    "querydomain": item["queryDomain"],
                    "serverip": item["serverIp"],
                    "querytype": item["queryType"],
                    "rcode": item["rcode"],
                    "comments": item["comments"],
                },
            },
            ensure_ascii=False,
        )
        rows.append(
            {
                "id": item["id"],
                "alertType": item["alertType"],
                "alertTypeLabel": item["alertTypeLabel"],
                "createTime": event_time.isoformat(),
                "eventTime": event_time.isoformat(),
                "queryDomain": item["queryDomain"],
                "serverIp": item["serverIp"],
                "queryType": item["queryType"],
                "rcode": item["rcode"],
                "comments": item["comments"],
                "rawValid": True,
                "rawContent": raw_content,
            }
        )
    if filters.get("alert_type"):
        rows = [item for item in rows if item["alertType"] == filters.get("alert_type")]
    if filters.get("keyword"):
        keyword = str(filters.get("keyword")).lower()
        rows = [
            item
            for item in rows
            if keyword in item["queryDomain"].lower()
            or keyword in item["serverIp"].lower()
            or keyword in item["alertType"].lower()
        ]
    total = len(rows)
    paged_rows = rows[(page - 1) * size : page * size]
    type_counts = {}
    rcode_counts = {}
    query_type_counts = {}
    for item in rows:
        type_counts[item["alertType"]] = type_counts.get(item["alertType"], 0) + 1
        rcode_counts[item["rcode"]] = rcode_counts.get(item["rcode"], 0) + 1
        query_type_counts[item["queryType"]] = query_type_counts.get(item["queryType"], 0) + 1
    return {
        "filters": {
            "window": filters.get("window") or "24h",
            "start": _format_datetime(now - WINDOW_DELTAS["24h"]),
            "end": _format_datetime(now),
            "alertType": filters.get("alert_type") or "",
            "keyword": filters.get("keyword") or "",
            "page": page,
            "size": size,
        },
        "summary": {
            "totalAlerts": total,
            "alertTypeCount": len(type_counts),
            "domainCount": len({item["queryDomain"] for item in rows}),
            "serverIpCount": len({item["serverIp"] for item in rows}),
            "latestAlertTime": paged_rows[0]["eventTime"] if paged_rows else None,
        },
        "options": {
            "windows": [
                {"code": "1h", "name": "最近 1 小时"},
                {"code": "24h", "name": "最近 24 小时"},
                {"code": "7d", "name": "最近 7 天"},
            ],
            "alertTypes": [
                {"code": code, "name": _alert_type_label(code), "count": count}
                for code, count in sorted(type_counts.items())
            ],
        },
        "charts": {
            "timelineGranularity": "hour",
            "timeline": [{"name": item["eventTime"][11:16], "value": 1} for item in rows],
            "typeDistribution": [
                {"name": _alert_type_label(code), "code": code, "value": count}
                for code, count in sorted(type_counts.items())
            ],
            "rcodeDistribution": [{"name": code, "value": count} for code, count in sorted(rcode_counts.items())],
            "queryTypeDistribution": [
                {"name": code, "value": count} for code, count in sorted(query_type_counts.items())
            ],
        },
        "rankings": {
            "topDomains": [{"name": item["queryDomain"], "value": 1} for item in rows[:10]],
            "topServerIps": [{"name": item["serverIp"], "value": 1} for item in rows[:10]],
        },
        "rows": paged_rows,
        "pagination": {
            "page": page,
            "size": size,
            "total": total,
            "totalPages": (total + size - 1) // size if size else 0,
        },
        "performance": {
            "timeIndexed": True,
            "topLimit": 10,
            "detailPaginated": True,
            "largeRange": False,
        },
    }


def _unavailable_passive_alerts_overview(filters, start, end):
    """被动测量库未配置时的降级响应：结构与正常响应一致，前端可正常渲染空数据。"""
    page = filters.get("page") or 1
    size = filters.get("size") or 20
    timeline_format, timeline_granularity = _granularity(start, end)
    return {
        "available": False,
        "message": "被动测量数据库未配置 PASSIVE_ALERTS_DB_* 环境变量",
        "filters": {
            "window": filters.get("window") or "24h",
            "start": _format_datetime(start),
            "end": _format_datetime(end),
            "alertType": filters.get("alert_type") or "",
            "keyword": filters.get("keyword") or "",
            "page": page,
            "size": size,
        },
        "summary": {
            "totalAlerts": 0,
            "alertTypeCount": 0,
            "domainCount": 0,
            "serverIpCount": 0,
            "latestAlertTime": None,
        },
        "options": {
            "windows": [
                {"code": "1h", "name": "最近 1 小时"},
                {"code": "24h", "name": "最近 24 小时"},
                {"code": "7d", "name": "最近 7 天"},
            ],
            "alertTypes": [],
        },
        "charts": {
            "timelineGranularity": timeline_granularity,
            "timeline": [],
            "typeDistribution": [],
            "rcodeDistribution": [],
            "queryTypeDistribution": [],
        },
        "rankings": {"topDomains": [], "topServerIps": []},
        "rows": [],
        "pagination": {
            "page": page,
            "size": size,
            "total": 0,
            "totalPages": 0,
        },
        "performance": {
            "timeIndexed": True,
            "topLimit": 10,
            "detailPaginated": True,
            "largeRange": (end - start) > timedelta(days=7),
        },
    }


def build_passive_alerts_overview(filters):
    if filters.get("preset") == "public":
        return _public_preset_alerts_overview(filters)

    where_sql, params, start, end = _base_where(filters)
    page = filters.get("page") or 1
    size = filters.get("size") or 20
    offset = (page - 1) * size
    timeline_format, timeline_granularity = _granularity(start, end)

    try:
        connection = connections[PASSIVE_ALERTS_DB_ALIAS]
    except ConnectionDoesNotExist:
        return _unavailable_passive_alerts_overview(filters, start, end)

    try:
        with connection.cursor() as cursor:
            total = int(_run_scalar(cursor, f"SELECT COUNT(*) AS value FROM {PASSIVE_ALERTS_TABLE}{where_sql}", params) or 0)
            latest = _run_scalar(cursor, f"SELECT MAX(create_time) AS value FROM {PASSIVE_ALERTS_TABLE}{where_sql}", params)
            type_rows = _run_query(
                cursor,
                "SELECT alert_type AS alertType, COUNT(*) AS count "
                f"FROM {PASSIVE_ALERTS_TABLE}{where_sql} GROUP BY alert_type ORDER BY count DESC, alert_type ASC LIMIT 20",
                params,
            )
            domain_count = int(
                _run_scalar(
                    cursor,
                    "SELECT COUNT(DISTINCT JSON_UNQUOTE(JSON_EXTRACT(raw_content, '$.data.querydomain'))) AS value "
                    f"FROM {PASSIVE_ALERTS_TABLE}{where_sql} AND JSON_UNQUOTE(JSON_EXTRACT(raw_content, '$.data.querydomain')) <> ''",
                    params,
                )
                or 0
            )
            server_ip_count = int(
                _run_scalar(
                    cursor,
                    "SELECT COUNT(DISTINCT JSON_UNQUOTE(JSON_EXTRACT(raw_content, '$.data.serverip'))) AS value "
                    f"FROM {PASSIVE_ALERTS_TABLE}{where_sql} AND JSON_UNQUOTE(JSON_EXTRACT(raw_content, '$.data.serverip')) <> ''",
                    params,
                )
                or 0
            )
            timeline_rows = _run_query(
                cursor,
                "SELECT DATE_FORMAT(create_time, %s) AS name, COUNT(*) AS value "
                f"FROM {PASSIVE_ALERTS_TABLE}{where_sql} GROUP BY name ORDER BY name ASC",
                [timeline_format] + params,
            )
            rcode_rows = _run_query(
                cursor,
                "SELECT COALESCE(JSON_UNQUOTE(JSON_EXTRACT(raw_content, '$.data.rcode')), '未知') AS name, COUNT(*) AS value "
                f"FROM {PASSIVE_ALERTS_TABLE}{where_sql} GROUP BY name ORDER BY value DESC LIMIT 12",
                params,
            )
            querytype_rows = _run_query(
                cursor,
                "SELECT COALESCE(JSON_UNQUOTE(JSON_EXTRACT(raw_content, '$.data.querytype')), '未知') AS name, COUNT(*) AS value "
                f"FROM {PASSIVE_ALERTS_TABLE}{where_sql} GROUP BY name ORDER BY value DESC LIMIT 12",
                params,
            )
            top_domains = _run_query(
                cursor,
                "SELECT JSON_UNQUOTE(JSON_EXTRACT(raw_content, '$.data.querydomain')) AS name, COUNT(*) AS value "
                f"FROM {PASSIVE_ALERTS_TABLE}{where_sql} AND JSON_UNQUOTE(JSON_EXTRACT(raw_content, '$.data.querydomain')) <> '' "
                "GROUP BY name ORDER BY value DESC LIMIT 10",
                params,
            )
            top_server_ips = _run_query(
                cursor,
                "SELECT JSON_UNQUOTE(JSON_EXTRACT(raw_content, '$.data.serverip')) AS name, COUNT(*) AS value "
                f"FROM {PASSIVE_ALERTS_TABLE}{where_sql} AND JSON_UNQUOTE(JSON_EXTRACT(raw_content, '$.data.serverip')) <> '' "
                "GROUP BY name ORDER BY value DESC LIMIT 10",
                params,
            )
            rows = _run_query(
                cursor,
                "SELECT id, alert_type, raw_content, create_time "
                f"FROM {PASSIVE_ALERTS_TABLE}{where_sql} ORDER BY create_time DESC, id DESC LIMIT %s OFFSET %s",
                params + [size, offset],
            )
            all_type_rows = _run_query(
                cursor,
                "SELECT alert_type AS alertType, COUNT(*) AS count "
                f"FROM {PASSIVE_ALERTS_TABLE} GROUP BY alert_type ORDER BY count DESC, alert_type ASC",
            )
    except (OperationalError, ProgrammingError) as exc:
        raise ValidationError({"database": "被动测量数据库查询失败：%s" % exc})

    return {
        "filters": {
            "window": filters.get("window") or "24h",
            "start": _format_datetime(start),
            "end": _format_datetime(end),
            "alertType": filters.get("alert_type") or "",
            "keyword": filters.get("keyword") or "",
            "page": page,
            "size": size,
        },
        "summary": {
            "totalAlerts": total,
            "alertTypeCount": len([item for item in type_rows if item.get("alertType")]),
            "domainCount": domain_count,
            "serverIpCount": server_ip_count,
            "latestAlertTime": _format_datetime(latest),
        },
        "options": {
            "windows": [
                {"code": "1h", "name": "最近 1 小时"},
                {"code": "24h", "name": "最近 24 小时"},
                {"code": "7d", "name": "最近 7 天"},
            ],
            "alertTypes": [
                {
                    "code": item.get("alertType") or "",
                    "name": _alert_type_label(item.get("alertType")),
                    "count": int(item.get("count") or 0),
                }
                for item in all_type_rows
            ],
        },
        "charts": {
            "timelineGranularity": timeline_granularity,
            "timeline": [{"name": item.get("name") or "--", "value": int(item.get("value") or 0)} for item in timeline_rows],
            "typeDistribution": [
                {
                    "name": _alert_type_label(item.get("alertType")),
                    "code": item.get("alertType") or "",
                    "value": int(item.get("count") or 0),
                }
                for item in type_rows
            ],
            "rcodeDistribution": [{"name": str(item.get("name") or "未知"), "value": int(item.get("value") or 0)} for item in rcode_rows],
            "queryTypeDistribution": [
                {"name": str(item.get("name") or "未知"), "value": int(item.get("value") or 0)} for item in querytype_rows
            ],
        },
        "rankings": {
            "topDomains": [{"name": item.get("name") or "--", "value": int(item.get("value") or 0)} for item in top_domains],
            "topServerIps": [{"name": item.get("name") or "--", "value": int(item.get("value") or 0)} for item in top_server_ips],
        },
        "rows": [_row_payload(item) for item in rows],
        "pagination": {
            "page": page,
            "size": size,
            "total": total,
            "totalPages": (total + size - 1) // size if size else 0,
        },
        "performance": {
            "timeIndexed": True,
            "topLimit": 10,
            "detailPaginated": True,
            "largeRange": (end - start) > timedelta(days=7),
        },
    }
