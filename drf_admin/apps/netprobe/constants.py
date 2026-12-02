PROTOCOL_HTTP = "http"
PROTOCOL_PING = "ping"
PROTOCOL_DNS = "dns"
PROTOCOL_MTR = "mtr"
PROTOCOL_TRACEROUTE = "traceroute"
PROTOCOL_ALL = "all"

PROBE_PROTOCOLS = [
    PROTOCOL_HTTP,
    PROTOCOL_PING,
    PROTOCOL_DNS,
    PROTOCOL_MTR,
    PROTOCOL_TRACEROUTE,
]

DEFAULT_HTTP_OPTIONS = {
    "method": "GET",
    "timeout": 10,
    "follow_redirects": True,
    "verify_tls": True,
}

DEFAULT_PING_OPTIONS = {
    "count": 4,
    "timeout": 2,
}

DEFAULT_DNS_OPTIONS = {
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
}

DEFAULT_MTR_OPTIONS = {
    "max_hops": 20,
    "query_count": 3,
    "timeout": 2,
    "numeric": True,
}

DEFAULT_TRACEROUTE_OPTIONS = {
    "max_hops": 20,
    "query_count": 3,
    "timeout": 2,
    "numeric": True,
}

DEFAULT_PROTOCOL_OPTIONS = {
    PROTOCOL_HTTP: DEFAULT_HTTP_OPTIONS,
    PROTOCOL_PING: DEFAULT_PING_OPTIONS,
    PROTOCOL_DNS: DEFAULT_DNS_OPTIONS,
    PROTOCOL_MTR: DEFAULT_MTR_OPTIONS,
    PROTOCOL_TRACEROUTE: DEFAULT_TRACEROUTE_OPTIONS,
}

NODE_TRANSPORT_LOCAL = "local"
NODE_TRANSPORT_MQTT = "mqtt"
NODE_TRANSPORT_CHOICES = (
    (NODE_TRANSPORT_LOCAL, "本地执行"),
    (NODE_TRANSPORT_MQTT, "MQTT 探针"),
)

AGENT_STATUS_ONLINE = "online"
AGENT_STATUS_OFFLINE = "offline"
AGENT_STATUS_DISABLED = "disabled"
AGENT_STATUS_MAINTENANCE = "maintenance"
AGENT_STATUS_CHOICES = (
    (AGENT_STATUS_ONLINE, "在线"),
    (AGENT_STATUS_OFFLINE, "离线"),
    (AGENT_STATUS_DISABLED, "停用"),
    (AGENT_STATUS_MAINTENANCE, "维护"),
)

PROBE_JOB_KIND_SINGLE = "single"
PROBE_JOB_KIND_BATCH = "batch"
PROBE_JOB_KIND_CHOICES = (
    (PROBE_JOB_KIND_SINGLE, "单目标"),
    (PROBE_JOB_KIND_BATCH, "批量"),
)

PROBE_JOB_STATUS_QUEUED = "queued"
PROBE_JOB_STATUS_PUBLISHED = "published"
PROBE_JOB_STATUS_RUNNING = "running"
PROBE_JOB_STATUS_SUCCESS = "success"
PROBE_JOB_STATUS_PARTIAL = "partial"
PROBE_JOB_STATUS_FAILED = "failed"
PROBE_JOB_STATUS_TIMEOUT = "timeout"
PROBE_JOB_STATUS_CANCELLED = "cancelled"
PROBE_JOB_STATUS_CHOICES = (
    (PROBE_JOB_STATUS_QUEUED, "待发布"),
    (PROBE_JOB_STATUS_PUBLISHED, "已发布"),
    (PROBE_JOB_STATUS_RUNNING, "执行中"),
    (PROBE_JOB_STATUS_SUCCESS, "成功"),
    (PROBE_JOB_STATUS_PARTIAL, "部分成功"),
    (PROBE_JOB_STATUS_FAILED, "失败"),
    (PROBE_JOB_STATUS_TIMEOUT, "超时"),
    (PROBE_JOB_STATUS_CANCELLED, "取消"),
)

PROBE_STEP_STATUS_PENDING = "pending"
PROBE_STEP_STATUS_RUNNING = "running"
PROBE_STEP_STATUS_SUCCESS = "success"
PROBE_STEP_STATUS_FAILED = "failed"
PROBE_STEP_STATUS_CHOICES = (
    (PROBE_STEP_STATUS_PENDING, "待执行"),
    (PROBE_STEP_STATUS_RUNNING, "执行中"),
    (PROBE_STEP_STATUS_SUCCESS, "成功"),
    (PROBE_STEP_STATUS_FAILED, "失败"),
)
