import json
from urllib.parse import urlparse

from django.conf import settings


DEFAULT_TOPIC_PREFIX = "probe"


def get_probe_topic_prefix():
    return getattr(settings, "PROBE_MQTT_TOPIC_PREFIX", DEFAULT_TOPIC_PREFIX).strip("/") or DEFAULT_TOPIC_PREFIX


def build_topic(*parts):
    prefix = get_probe_topic_prefix()
    clean_parts = [prefix] + [str(part).strip("/") for part in parts if str(part).strip("/")]
    return "/".join(clean_parts)


def build_job_topic(agent_code):
    return build_topic("jobs", agent_code)


def build_control_topic(agent_code):
    return build_topic("control", agent_code)


def build_status_topic(agent_code):
    return build_topic("status", agent_code)


def build_results_topic(agent_code, job_no=None):
    if job_no:
        return build_topic("results", agent_code, job_no)
    return build_topic("results", agent_code)


def build_events_topic(agent_code):
    return build_topic("events", agent_code)


def build_bridge_subscriptions():
    prefix = get_probe_topic_prefix()
    return [
        ("/".join([prefix, "status", "+"]), 1),
        ("/".join([prefix, "results", "+", "+"]), 1),
        ("/".join([prefix, "events", "+"]), 1),
    ]


def parse_topic(topic):
    prefix = get_probe_topic_prefix()
    parts = (topic or "").strip("/").split("/")
    if len(parts) < 3 or parts[0] != prefix:
        return {"kind": "", "agent_code": "", "job_no": ""}
    result = {"kind": parts[1], "agent_code": parts[2], "job_no": ""}
    if result["kind"] == "results" and len(parts) >= 4:
        result["job_no"] = parts[3]
    return result


def build_job_payload_from_steps(job, steps):
    return {
        "jobId": job.job_no,
        "jobDbId": job.id,
        "kind": job.kind,
        "executionRef": {
            "executionRegionId": job.execution_region_id,
            "batchExecutionId": job.batch_execution_id,
            "logicalTaskId": job.logical_task_id,
        },
        "chunkIndex": job.chunk_index,
        "deadlineAt": job.deadline_at.isoformat() if job.deadline_at else None,
        "steps": list(steps or []),
    }


def build_job_payload(job):
    steps = []
    for step in job.steps.order_by("sequence", "id"):
        payload_step = {
            "sequence": step.sequence,
            "protocol": step.protocol,
            "target": step.target,
            "options": step.options,
        }
        if step.id is not None:
            payload_step["stepId"] = step.id
        steps.append(payload_step)
    return build_job_payload_from_steps(job, steps)


def get_mqtt_runtime_config():
    wss_url = getattr(settings, "PROBE_MQTT_WSS_URL", "wss://mqtt.example.com/mqtt")
    parsed = urlparse(wss_url)
    secure = parsed.scheme in {"wss", "mqtts", "ssl", "tls"}
    return {
        "url": wss_url,
        "host": parsed.hostname or getattr(settings, "PROBE_MQTT_HOST", "mqtt.example.com"),
        "port": parsed.port or (443 if secure else 80),
        "path": parsed.path or "/mqtt",
        "transport": "websockets",
        "tls": secure,
        "topicPrefix": get_probe_topic_prefix(),
        "qos": int(getattr(settings, "PROBE_MQTT_QOS", 1)),
        "keepalive": int(getattr(settings, "PROBE_MQTT_KEEPALIVE", 60)),
        "username": getattr(settings, "PROBE_MQTT_USERNAME", ""),
        "password": getattr(settings, "PROBE_MQTT_PASSWORD", ""),
        "caCert": getattr(settings, "PROBE_MQTT_CA_CERT", ""),
        "clientCert": getattr(settings, "PROBE_MQTT_CLIENT_CERT", ""),
        "clientKey": getattr(settings, "PROBE_MQTT_CLIENT_KEY", ""),
    }


def build_agent_register_response(agent):
    runtime = get_mqtt_runtime_config()
    public_url = getattr(settings, "PROBE_MQTT_PUBLIC_WSS_URL", "").strip() or runtime["url"]
    public_parsed = urlparse(public_url)
    public_secure = public_parsed.scheme in {"wss", "mqtts", "ssl", "tls"}
    return {
        "agentCode": agent.code,
        "broker": {
            "url": public_url,
            "host": public_parsed.hostname or runtime["host"],
            "port": public_parsed.port or (443 if public_secure else 80),
            "path": public_parsed.path or runtime["path"],
            "transport": runtime["transport"],
            "tls": public_secure,
            "qos": runtime["qos"],
            "keepalive": runtime["keepalive"],
            "username": runtime["username"],
            "password": runtime["password"],
        },
        "topics": {
            "jobs": build_job_topic(agent.code),
            "control": build_control_topic(agent.code),
            "status": build_status_topic(agent.code),
            "results": build_results_topic(agent.code),
            "events": build_events_topic(agent.code),
        },
        "heartbeatIntervalSec": int(getattr(settings, "PROBE_HEARTBEAT_INTERVAL_SECONDS", 30)),
        "jobChunkSize": int(getattr(settings, "PROBE_JOB_CHUNK_SIZE", 128)),
        "jobLeaseSeconds": int(getattr(settings, "PROBE_JOB_LEASE_SECONDS", 900)),
        "executionDeadlineSeconds": int(getattr(settings, "PROBE_EXECUTION_DEADLINE_SECONDS", 600)),
        "celeryTaskTimeoutSec": int(getattr(settings, "PROBE_CELERY_TASK_TIMEOUT_SECONDS", 600)),
        "jobWorkers": int(getattr(settings, "PROBE_AGENT_JOB_WORKERS", 2)),
        "stepWorkers": int(getattr(settings, "PROBE_AGENT_STEP_WORKERS", 32)),
        "jobQueueSize": int(getattr(settings, "PROBE_AGENT_JOB_QUEUE_SIZE", 32)),
        "mqttClientId": agent.broker_client_id or "probe-%s" % agent.code,
        "tls": {
            "caCert": runtime["caCert"],
            "clientCert": runtime["clientCert"],
            "clientKey": runtime["clientKey"],
        },
    }


def dumps_payload(value):
    return json.dumps(value, ensure_ascii=False)
