from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import date, datetime

from netprobe.services.executors import execute_probe


BATCH_ALLOWED_DETAIL_KEYS = {
    "http": {
        "url",
        "http_status",
        "total_ms",
        "redirect_count",
        "body_size",
        "response_headers_text",
        "tls_info_text",
    },
    "ping": {
        "sent_count",
        "recv_count",
        "loss_pct",
        "min_ms",
        "avg_ms",
        "max_ms",
        "mdev_ms",
        "ttl",
    },
    "dns": {
        "resolver_ip",
        "record_type",
        "rcode",
        "query_ms",
        "answers_text",
        "authority_text",
        "additional_text",
        "resolved_ips_text",
        "cname_chain_text",
        "observation_payload",
    },
    "mtr": {
        "max_hops",
        "probe_count",
        "hop_count",
        "destination_reached",
        "packet_loss_pct",
        "best_latency_ms",
        "avg_latency_ms",
        "worst_latency_ms",
        "jitter_ms",
        "hops_text",
    },
    "traceroute": {
        "max_hops",
        "probe_count",
        "hop_count",
        "destination_reached",
        "hops_text",
    },
}


def utc_now():
    return datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


def make_json_safe(value):
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, dict):
        return {str(key): make_json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [make_json_safe(item) for item in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def build_failed_step_result(step, error_code, error_message):
    started_at = utc_now()
    return {
        "stepId": step.get("stepId"),
        "sequence": step.get("sequence"),
        "protocol": step.get("protocol"),
        "target": step.get("target"),
        "success": False,
        "resolvedTarget": "",
        "latencyMs": None,
        "resultCode": "",
        "errorCode": error_code,
        "errorMessage": str(error_message),
        "detail": {},
        "rawPayload": {},
        "startedAt": started_at,
        "finishedAt": utc_now(),
    }


def execute_step_payload(step):
    step_started = utc_now()
    try:
        result = execute_probe(step.get("protocol"), step.get("target"), step.get("options") or {})
    except Exception as exc:  # pragma: no cover - last-resort safety net
        return build_failed_step_result(step, "agent_execute_error", exc)
    return {
        "stepId": step.get("stepId"),
        "sequence": step.get("sequence"),
        "protocol": step.get("protocol"),
        "target": step.get("target"),
        "success": bool(result.get("success")),
        "resolvedTarget": result.get("resolved_target", ""),
        "latencyMs": result.get("latency_ms"),
        "resultCode": result.get("result_code", ""),
        "errorCode": result.get("error_code", ""),
        "errorMessage": result.get("error_message", ""),
        "detail": make_json_safe(result.get("detail", {})),
        "rawPayload": make_json_safe(result.get("raw_payload", {})),
        "startedAt": step_started,
        "finishedAt": utc_now(),
    }


def compact_batch_step_result(result_step):
    protocol = str(result_step.get("protocol") or "").lower()
    allowed_detail_keys = BATCH_ALLOWED_DETAIL_KEYS.get(protocol)
    compacted = dict(result_step)
    detail = dict(compacted.get("detail") or {})
    if allowed_detail_keys is not None:
        detail = {
            key: make_json_safe(value)
            for key, value in detail.items()
            if key in allowed_detail_keys
        }
    compacted["detail"] = detail
    compacted["rawPayload"] = {}
    return compacted


def execute_steps_payloads(steps, step_workers=1):
    normalized_steps = list(steps or [])
    if not normalized_steps:
        return [], 0

    worker_count = max(1, int(step_workers or 1))
    result_steps = [None] * len(normalized_steps)
    success_count = 0

    if worker_count == 1 or len(normalized_steps) == 1:
        for index, step in enumerate(normalized_steps):
            result_steps[index] = execute_step_payload(step)
            if result_steps[index]["success"]:
                success_count += 1
        return result_steps, success_count

    with ThreadPoolExecutor(max_workers=min(worker_count, len(normalized_steps))) as executor:
        future_map = {
            executor.submit(execute_step_payload, step): index
            for index, step in enumerate(normalized_steps)
        }
        for future in as_completed(future_map):
            index = future_map[future]
            try:
                result_step = future.result()
            except Exception as exc:  # pragma: no cover - execute_step_payload should already be safe
                result_step = build_failed_step_result(normalized_steps[index], "agent_execute_error", exc)
            result_steps[index] = result_step
            if result_step["success"]:
                success_count += 1
    return result_steps, success_count


def execute_job_payload(job_id, steps, step_workers=1):
    started_at = utc_now()
    result_steps, success_count = execute_steps_payloads(steps, step_workers=step_workers)
    if len(result_steps) > 1:
        result_steps = [compact_batch_step_result(item) for item in result_steps]
    total_steps = len(result_steps)
    return {
        "jobId": job_id,
        "startedAt": started_at,
        "finishedAt": utc_now(),
        "steps": result_steps,
        "summary": {
            "totalSteps": total_steps,
            "successSteps": success_count,
            "failedSteps": total_steps - success_count,
        },
    }
