import csv
import io
import json
import re
from typing import Dict, Iterable, List, Optional, Tuple

from django.conf import settings
from django.db import transaction
from rest_framework.exceptions import ValidationError

from netprobe.models import NetProbeBatchExecution, NetProbeBatchTarget, NetProbeBatchTask, NetProbeTask
from netprobe.services.executors import (
    clean_dns_probe_options,
    execute_dns_probe,
    execute_http_probe,
    execute_mtr_probe,
    execute_ping_probe,
    execute_traceroute_probe,
)


BATCH_MAX_VALID_TARGETS = None
BATCH_MAX_FILE_SIZE = 2 * 1024 * 1024
BATCH_MAX_WORKERS = 20
BATCH_RESULT_FLUSH_SIZE = 20
BATCH_RESULT_PAGE_SIZE = 20

DOMAIN_RE = re.compile(
    r"^(?!:\/\/)(?:(?!-)(?:[a-zA-Z0-9-]{1,63}\.)+(?:[a-zA-Z]{2,63}|xn--[a-zA-Z0-9\-]{2,59}))$"
)

BATCH_OPTION_DEFAULTS = {
    NetProbeTask.PROTOCOL_HTTP: {
        "method": "GET",
        "timeout": 10,
        "follow_redirects": True,
        "verify_tls": True,
    },
    NetProbeTask.PROTOCOL_PING: {
        "count": 4,
        "timeout": 2,
    },
    NetProbeTask.PROTOCOL_DNS: {
        "resolver": "8.8.8.8",
        "record_type": "A",
        "timeout": 3,
        "transport": "udp",
        "server_mode": "resolver",
        "repeat_count": 1,
        "edns": True,
        "dnssec": False,
        "random_label": False,
        "compare_with_trust": False,
    },
    NetProbeTask.PROTOCOL_MTR: {
        "max_hops": 20,
        "query_count": 3,
        "timeout": 2,
        "numeric": True,
    },
    NetProbeTask.PROTOCOL_TRACEROUTE: {
        "max_hops": 20,
        "query_count": 3,
        "timeout": 2,
        "numeric": True,
    },
}

BATCH_PROTOCOLS = (
    NetProbeTask.PROTOCOL_HTTP,
    NetProbeTask.PROTOCOL_PING,
    NetProbeTask.PROTOCOL_DNS,
    NetProbeTask.PROTOCOL_MTR,
    NetProbeTask.PROTOCOL_TRACEROUTE,
)


def get_batch_protocol_choices():
    return tuple((code, label) for code, label in NetProbeBatchTask.PROTOCOL_CHOICES)


def get_batch_max_workers() -> int:
    return max(1, int(getattr(settings, "NETPROBE_BATCH_LOCAL_MAX_WORKERS", BATCH_MAX_WORKERS)))


def get_batch_result_flush_size() -> int:
    return max(1, int(getattr(settings, "NETPROBE_BATCH_RESULT_FLUSH_SIZE", BATCH_RESULT_FLUSH_SIZE)))


def expand_batch_protocols(protocol: str) -> List[str]:
    if protocol == NetProbeBatchTask.PROTOCOL_ALL:
        return list(BATCH_PROTOCOLS)
    return [protocol]


def get_batch_default_options(protocol: str) -> Dict:
    if protocol == NetProbeBatchTask.PROTOCOL_ALL:
        return {item: dict(BATCH_OPTION_DEFAULTS.get(item, {})) for item in BATCH_PROTOCOLS}
    return dict(BATCH_OPTION_DEFAULTS.get(protocol, {}))


def clean_single_batch_options(protocol: str, options: Optional[Dict]) -> Dict:
    defaults = get_batch_default_options(protocol)
    options = options or {}
    if not isinstance(options, dict):
        raise ValidationError({"options": "options 必须是 JSON 对象"})

    cleaned = dict(defaults)
    if protocol == NetProbeTask.PROTOCOL_HTTP:
        method = str(options.get("method", cleaned["method"])).upper()
        if method not in {"GET", "HEAD"}:
            raise ValidationError({"options": "HTTP 仅支持 GET/HEAD"})
        cleaned["method"] = method
        cleaned["timeout"] = max(1, min(30, int(options.get("timeout", cleaned["timeout"]))))
        cleaned["follow_redirects"] = bool(options.get("follow_redirects", cleaned["follow_redirects"]))
        cleaned["verify_tls"] = bool(options.get("verify_tls", cleaned["verify_tls"]))
    elif protocol == NetProbeTask.PROTOCOL_DNS:
        try:
            cleaned = clean_dns_probe_options("example.com", options)
        except ValueError as exc:
            raise ValidationError({"options": str(exc)})
        # 这里只是借占位域名补全默认值。query_plan / zone_domain 必须留到执行时按每个真实目标生成：
        # 执行器 clean_dns_probe_options 看到 options 里已有 query_plan 就会直接沿用，所有域名都会被查成占位域名
        cleaned.pop("query_plan", None)
        cleaned.pop("zone_domain", None)
    elif protocol == NetProbeTask.PROTOCOL_PING:
        cleaned["count"] = max(1, min(10, int(options.get("count", cleaned["count"]))))
        cleaned["timeout"] = max(1, min(10, int(options.get("timeout", cleaned["timeout"]))))
    elif protocol == NetProbeTask.PROTOCOL_MTR:
        cleaned["max_hops"] = max(1, min(30, int(options.get("max_hops", cleaned["max_hops"]))))
        cleaned["query_count"] = max(1, min(10, int(options.get("query_count", cleaned["query_count"]))))
        cleaned["timeout"] = max(1, min(10, int(options.get("timeout", cleaned["timeout"]))))
        cleaned["numeric"] = bool(options.get("numeric", cleaned["numeric"]))
    elif protocol == NetProbeTask.PROTOCOL_TRACEROUTE:
        cleaned["max_hops"] = max(1, min(30, int(options.get("max_hops", cleaned["max_hops"]))))
        cleaned["query_count"] = max(1, min(10, int(options.get("query_count", cleaned["query_count"]))))
        cleaned["timeout"] = max(1, min(10, int(options.get("timeout", cleaned["timeout"]))))
        cleaned["numeric"] = bool(options.get("numeric", cleaned["numeric"]))
    return cleaned


def clean_batch_options(protocol: str, options: Optional[Dict]) -> Dict:
    options = options or {}
    if protocol == NetProbeBatchTask.PROTOCOL_ALL:
        if not isinstance(options, dict):
            raise ValidationError({"options": "options 必须是 JSON 对象"})
        return {
            item: clean_single_batch_options(item, options.get(item) or {})
            for item in BATCH_PROTOCOLS
        }
    return clean_single_batch_options(protocol, options)


def parse_batch_input(protocol: str, input_mode: str, targets_text: str = "", uploaded_file=None) -> Dict:
    rows = list(iter_batch_rows(input_mode, targets_text=targets_text, uploaded_file=uploaded_file))
    if not rows:
        raise ValidationError({"targets_text": "未检测到有效输入内容"})

    parsed_records = []
    seen_targets = set()
    valid_count = 0
    invalid_count = 0
    duplicate_count = 0

    for line_no, raw_target in rows:
        normalized_target = normalize_domain(raw_target)
        if not normalized_target:
            continue
        if not is_valid_domain(normalized_target):
            parsed_records.append(
                {
                    "line_no": line_no,
                    "raw_target": raw_target.strip(),
                    "normalized_target": normalized_target,
                    "input_status": NetProbeBatchTarget.STATUS_INVALID,
                    "skip_reason": "域名格式非法",
                }
            )
            invalid_count += 1
            continue
        if normalized_target in seen_targets:
            parsed_records.append(
                {
                    "line_no": line_no,
                    "raw_target": raw_target.strip(),
                    "normalized_target": normalized_target,
                    "input_status": NetProbeBatchTarget.STATUS_DUPLICATE,
                    "skip_reason": "重复域名",
                }
            )
            duplicate_count += 1
            continue
        seen_targets.add(normalized_target)
        parsed_records.append(
            {
                "line_no": line_no,
                "raw_target": raw_target.strip(),
                "normalized_target": normalized_target,
                "input_status": NetProbeBatchTarget.STATUS_VALID,
                "skip_reason": "",
            }
        )
        valid_count += 1

    if valid_count == 0:
        raise ValidationError({"targets_text": "未检测到有效域名"})
    if BATCH_MAX_VALID_TARGETS and valid_count > BATCH_MAX_VALID_TARGETS:
        raise ValidationError({"targets_text": "单次批量任务最多允许 %s 个有效域名" % BATCH_MAX_VALID_TARGETS})

    return {
        "records": parsed_records,
        "stats": {
            "total_input_count": len(parsed_records),
            "valid_target_count": valid_count,
            "invalid_target_count": invalid_count,
            "duplicate_count": duplicate_count,
        },
    }


def iter_batch_rows(input_mode: str, targets_text: str = "", uploaded_file=None) -> Iterable[Tuple[int, str]]:
    if input_mode == NetProbeBatchTask.INPUT_MODE_TEXT:
        for line_no, line in enumerate((targets_text or "").splitlines(), start=1):
            value = line.strip()
            if not value or value.startswith("#"):
                continue
            yield line_no, value
        return

    if not uploaded_file:
        raise ValidationError({"file": "请上传 txt/csv 文件"})
    if uploaded_file.size > BATCH_MAX_FILE_SIZE:
        raise ValidationError({"file": "上传文件不能超过 2 MB"})

    extension = get_file_extension(uploaded_file.name)
    if extension not in {"txt", "csv"}:
        raise ValidationError({"file": "仅支持 txt/csv 文件"})
    try:
        content = uploaded_file.read().decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ValidationError({"file": "文件必须使用 UTF-8 编码"})

    if extension == "txt":
        for line_no, line in enumerate(content.splitlines(), start=1):
            value = line.strip()
            if not value or value.startswith("#"):
                continue
            yield line_no, value
        return

    rows = list(csv.reader(io.StringIO(content)))
    if not rows:
        return
    header_index = get_csv_target_column(rows[0])
    start_index = 1 if header_index is not None else 0
    value_index = header_index or 0
    for row_no, row in enumerate(rows[start_index:], start=start_index + 1):
        if not row or value_index >= len(row):
            continue
        value = row[value_index].strip()
        if not value or value.startswith("#"):
            continue
        yield row_no, value


def get_csv_target_column(header_row: List[str]) -> Optional[int]:
    normalized = [str(item).strip().lower() for item in header_row]
    for keyword in ("domain", "target"):
        if keyword in normalized:
            return normalized.index(keyword)
    return None


def normalize_domain(raw_target: str) -> str:
    value = str(raw_target or "").strip().lower()
    if value.endswith("."):
        value = value[:-1]
    return value


def is_valid_domain(value: str) -> bool:
    return bool(DOMAIN_RE.match(value))


def get_file_extension(filename: str) -> str:
    if "." not in (filename or ""):
        return ""
    return filename.rsplit(".", 1)[-1].lower()


def create_batch_task_with_execution(
    protocol: str,
    input_mode: str,
    source_file_name: str,
    region_codes: List[str],
    options: Dict,
    parsed_input: Dict,
    created_by,
    client_ip: Optional[str],
    mode: str = NetProbeBatchTask.MODE_ONCE,
    schedule_cron: str = "",
):
    stats = parsed_input["stats"]
    records = parsed_input["records"]
    with transaction.atomic():
        task = NetProbeBatchTask.objects.create(
            mode=mode,
            protocol=protocol,
            input_mode=input_mode,
            source_file_name=source_file_name or "",
            schedule_cron=schedule_cron or "",
            status=NetProbeBatchTask.STATUS_PENDING if mode == NetProbeBatchTask.MODE_ONCE else NetProbeBatchTask.STATUS_PENDING,
            created_by=created_by,
            client_ip=client_ip,
            total_input_count=stats["total_input_count"],
            valid_target_count=stats["valid_target_count"],
            invalid_target_count=stats["invalid_target_count"],
            duplicate_count=stats["duplicate_count"],
        )
        task.set_region_codes(region_codes)
        task.set_options(options)
        task.save(update_fields=["region_codes_text", "options_text", "update_time"])
        NetProbeBatchTarget.objects.bulk_create(
            [
                NetProbeBatchTarget(
                    task=task,
                    line_no=item["line_no"],
                    raw_target=item["raw_target"],
                    normalized_target=item["normalized_target"],
                    input_status=item["input_status"],
                    skip_reason=item["skip_reason"],
                )
                for item in records
            ],
            batch_size=200,
        )
        execution = None
        if mode == NetProbeBatchTask.MODE_ONCE:
            execution = NetProbeBatchExecution.objects.create(
                task=task,
                trigger_type=NetProbeBatchExecution.TRIGGER_MANUAL,
                status=NetProbeBatchExecution.STATUS_PENDING,
            )
    return task, execution


def replace_batch_task_targets(
    task,
    parsed_input: Dict,
    input_mode: Optional[str] = None,
    source_file_name: Optional[str] = None,
    region_codes: Optional[List[str]] = None,
):
    stats = parsed_input["stats"]
    records = parsed_input["records"]
    with transaction.atomic():
        if input_mode:
            task.input_mode = input_mode
        if source_file_name is not None:
            task.source_file_name = source_file_name
        task.total_input_count = stats["total_input_count"]
        task.valid_target_count = stats["valid_target_count"]
        task.invalid_target_count = stats["invalid_target_count"]
        task.duplicate_count = stats["duplicate_count"]
        if region_codes is not None:
            task.set_region_codes(region_codes)
        task.save(
            update_fields=[
                "input_mode",
                "source_file_name",
                "region_codes_text",
                "total_input_count",
                "valid_target_count",
                "invalid_target_count",
                "duplicate_count",
                "update_time",
            ]
        )
        task.targets.all().delete()
        NetProbeBatchTarget.objects.bulk_create(
            [
                NetProbeBatchTarget(
                    task=task,
                    line_no=item["line_no"],
                    raw_target=item["raw_target"],
                    normalized_target=item["normalized_target"],
                    input_status=item["input_status"],
                    skip_reason=item["skip_reason"],
                )
                for item in records
            ],
            batch_size=200,
        )
    return task


def build_batch_execution(task, trigger_type=NetProbeBatchExecution.TRIGGER_MANUAL):
    return NetProbeBatchExecution.objects.create(
        task=task,
        trigger_type=trigger_type,
        status=NetProbeBatchExecution.STATUS_PENDING,
    )


def build_batch_targets_text(task):
    rows = task.targets.order_by("line_no", "id").values_list("raw_target", flat=True)
    return "\n".join(list(rows))


def build_batch_probe_target(protocol: str, normalized_target: str) -> str:
    if protocol == NetProbeTask.PROTOCOL_HTTP:
        return "https://%s" % normalized_target
    return normalized_target


def normalize_batch_detail(protocol: str, detail: Dict) -> Dict:
    detail = detail or {}
    if protocol == NetProbeTask.PROTOCOL_HTTP:
        return {
            "url": detail.get("url", ""),
            "httpStatus": detail.get("http_status"),
            "totalMs": detail.get("total_ms"),
            "redirectCount": detail.get("redirect_count", 0),
            "bodySize": detail.get("body_size", 0),
            "responseHeaders": loads_text(detail.get("response_headers_text"), {}),
            "tlsInfo": loads_text(detail.get("tls_info_text"), {}),
        }
    if protocol == NetProbeTask.PROTOCOL_PING:
        return {
            "sentCount": detail.get("sent_count", 0),
            "recvCount": detail.get("recv_count", 0),
            "lossPct": detail.get("loss_pct"),
            "minMs": detail.get("min_ms"),
            "avgMs": detail.get("avg_ms"),
            "maxMs": detail.get("max_ms"),
            "mdevMs": detail.get("mdev_ms"),
            "ttl": detail.get("ttl"),
            "rawOutput": detail.get("raw_output_text", ""),
        }
    if protocol == NetProbeTask.PROTOCOL_DNS:
        return {
            "resolverIp": detail.get("resolver_ip", ""),
            "recordType": detail.get("record_type", ""),
            "rcode": detail.get("rcode", ""),
            "queryMs": detail.get("query_ms"),
            "answers": loads_text(detail.get("answers_text"), []),
            "authority": loads_text(detail.get("authority_text"), []),
            "additional": loads_text(detail.get("additional_text"), []),
            "resolvedIps": loads_text(detail.get("resolved_ips_text"), []),
            "cnameChain": loads_text(detail.get("cname_chain_text"), []),
        }
    if protocol == NetProbeTask.PROTOCOL_MTR:
        return {
            "maxHops": detail.get("max_hops"),
            "probeCount": detail.get("probe_count"),
            "hopCount": detail.get("hop_count"),
            "destinationReached": detail.get("destination_reached"),
            "packetLossPct": detail.get("packet_loss_pct"),
            "bestLatencyMs": detail.get("best_latency_ms"),
            "avgLatencyMs": detail.get("avg_latency_ms"),
            "worstLatencyMs": detail.get("worst_latency_ms"),
            "jitterMs": detail.get("jitter_ms"),
            "hops": loads_text(detail.get("hops_text"), []),
            "rawOutput": detail.get("raw_output_text", ""),
        }
    if protocol == NetProbeTask.PROTOCOL_TRACEROUTE:
        return {
            "maxHops": detail.get("max_hops"),
            "queryCount": detail.get("query_count"),
            "hopCount": detail.get("hop_count"),
            "destinationReached": detail.get("destination_reached"),
            "resolvedIp": detail.get("resolved_ip", ""),
            "hops": loads_text(detail.get("hops_text"), []),
            "rawOutput": detail.get("raw_output_text", ""),
        }
    return {
        "rawDetail": detail,
    }


def build_batch_result_code(protocol: str, result: Dict) -> str:
    if protocol == NetProbeTask.PROTOCOL_HTTP:
        http_status = (result.get("detail") or {}).get("http_status")
        return str(http_status) if http_status is not None else (result.get("error_code") or "")
    if protocol == NetProbeTask.PROTOCOL_DNS:
        return str((result.get("detail") or {}).get("rcode") or result.get("error_code") or "")
    if protocol == NetProbeTask.PROTOCOL_PING:
        return "PING_OK" if result.get("success") else str(result.get("error_code") or "PING_FAILED")
    if protocol == NetProbeTask.PROTOCOL_MTR:
        return "MTR_OK" if result.get("success") else str(result.get("error_code") or "MTR_FAILED")
    if protocol == NetProbeTask.PROTOCOL_TRACEROUTE:
        return "TRACE_OK" if result.get("success") else str(result.get("error_code") or "TRACEROUTE_FAILED")
    return str(result.get("error_code") or "")


def run_batch_target_probe(protocol: str, normalized_target: str, options: Dict, region=None, node=None) -> Dict:
    probe_target = build_batch_probe_target(protocol, normalized_target)
    if protocol == NetProbeTask.PROTOCOL_HTTP:
        return execute_http_probe(probe_target, options or {}, region=region, node=node)
    if protocol == NetProbeTask.PROTOCOL_PING:
        return execute_ping_probe(probe_target, options or {}, region=region, node=node)
    if protocol == NetProbeTask.PROTOCOL_DNS:
        return execute_dns_probe(probe_target, options or {}, region=region, node=node)
    if protocol == NetProbeTask.PROTOCOL_MTR:
        return execute_mtr_probe(probe_target, options or {}, region=region, node=node)
    if protocol == NetProbeTask.PROTOCOL_TRACEROUTE:
        return execute_traceroute_probe(probe_target, options or {}, region=region, node=node)
    raise ValueError("unsupported batch protocol: %s" % protocol)


def loads_text(value, default):
    if not value:
        return default
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default
