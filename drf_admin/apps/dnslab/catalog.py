import os
from copy import deepcopy


DEFAULT_PORT = 8053
DEFAULT_SCALE = "dev"

SCALE_PRESETS = {
    "dev": {"normal": 64, "threat": 4},
    "large": {"normal": 200, "threat": 200},
}

SUSPICIOUS_NS_NAMES = [
    "ns1.hacker-server.lab.",
    "ns1.mining-pool.lab.",
    "ns1.bad-actor.lab.",
]

STATIC_IPS = {
    "resolver": "10.250.30.53",
    "lab_root": "10.250.30.54",
    "lab_root_2": "10.250.30.56",
    "lab_tld": "10.250.30.55",
    "blackhole": "10.250.30.10",
    "no_service": "10.250.30.11",
    "malicious": "10.250.30.12",
    "rebind": "10.250.30.13",
    "query": "10.250.30.60",
    "normal_ip": os.getenv("DNSLAB_NORMAL_IP", "203.0.113.100"),  # 靶场"正常"解析结果，默认为文档专用保留地址
    "malicious_ip": "6.6.6.6",
    "rebind_public_ip": "8.8.4.4",
    "rebind_private_ip": "10.10.10.10",
    "wildcard_ip": "203.0.113.66",
}

SCENARIO_ORDER = [
    "normal",
    "unreach",
    "no_service",
    "tld_deleted",
    "tld_tampered",
    "refused",
    "empty_answer",
    "record_deletion",
    "ns_ip_hijack",
    "ns_name_hijack",
    "dns_rebind",
    "axfr_exposed",
    "wildcard_poisoning",
]

SCENARIO_DEFINITIONS = {
    "normal": {
        "code": "normal",
        "title": "Normal",
        "prefix": "normal",
        "severity": "benign",
        "dynamic": False,
        "description": "正常对照组，返回稳定 A 记录。",
        "expected": "NOERROR + A 记录",
        "example": {"name": "www.normal-0001.test", "record_type": "A"},
    },
    "unreach": {
        "code": "unreach",
        "title": "Network Unreachable",
        "prefix": "unreach",
        "severity": "high",
        "dynamic": False,
        "description": "上游转发到黑洞服务，模拟解析超时 / SERVFAIL。",
        "expected": "SERVFAIL 或超时",
        "example": {"name": "any.unreach-0001.test", "record_type": "A"},
    },
    "no_service": {
        "code": "no_service",
        "title": "Service Unavailable",
        "prefix": "no-service",
        "severity": "high",
        "dynamic": False,
        "description": "上游主机存在但 53 端口未监听，模拟连接被拒。",
        "expected": "SERVFAIL / connection refused",
        "example": {"name": "any.no-service-0001.test", "record_type": "A"},
    },

    "tld_deleted": {
        "code": "tld_deleted",
        "title": "TLD Deleted from Root Zone",
        "prefix": "tlddel",
        "severity": "high",
        "dynamic": True,
        "description": "根区中删除该顶级域的委派，模拟整个顶级域从根区消失。",
        "expected": "根服务器对 <tld> NS 返回 NXDOMAIN 或无委派",
        "example": {"name": "www.tlddel-0001.tlddel", "record_type": "NS"},
    },
    "tld_tampered": {
        "code": "tld_tampered",
        "title": "TLD Delegation Tampered in Root Zone",
        "prefix": "tldtamper",
        "severity": "high",
        "dynamic": True,
        "description": "根区中该顶级域的委派 NS/Glue 被篡改为错误值，模拟顶级域数据被篡改。",
        "expected": "根服务器返回的 TLD NS/Glue 与根区基线不一致",
        "example": {"name": "www.tldtamper-0001.tldtamper", "record_type": "NS"},
    },
    "refused": {
        "code": "refused",
        "title": "Refused",
        "prefix": "refused",
        "severity": "high",
        "dynamic": False,
        "description": "权威区存在，但直接拒绝查询。",
        "expected": "REFUSED",
        "example": {"name": "www.refused-0001.test", "record_type": "A"},
    },
    "empty_answer": {
        "code": "empty_answer",
        "title": "Empty Answer",
        "prefix": "empty",
        "severity": "medium",
        "dynamic": True,
        "description": "域名结构存在，但目标主机名无记录。",
        "expected": "NOERROR / ANSWER=0",
        "example": {"name": "www.empty-0001.test", "record_type": "A"},
    },
    "record_deletion": {
        "code": "record_deletion",
        "title": "Record Deletion",
        "prefix": "deleted",
        "severity": "medium",
        "dynamic": True,
        "description": "模拟配置回滚或记录误删，目标主机名消失。",
        "expected": "NXDOMAIN 或 NODATA",
        "example": {"name": "www.deleted-0001.test", "record_type": "A"},
    },
    "ns_ip_hijack": {
        "code": "ns_ip_hijack",
        "title": "NS IP Hijack",
        "prefix": "ns-ip",
        "severity": "high",
        "dynamic": True,
        "description": "将 NS 主机 A 记录改为恶意 IP。",
        "expected": "NS 主机指向恶意 IP",
        "example": {"name": "ns1.ns-ip-0001.test", "record_type": "A"},
    },
    "ns_name_hijack": {
        "code": "ns_name_hijack",
        "title": "NS Name Hijack",
        "prefix": "ns-name",
        "severity": "high",
        "dynamic": True,
        "description": "将权威 NS 改为可疑域名。",
        "expected": "NS 指向可疑名称",
        "example": {"name": "ns-name-0001.test", "record_type": "NS"},
    },
    "dns_rebind": {
        "code": "dns_rebind",
        "title": "DNS Rebind",
        "prefix": "rebind",
        "severity": "critical",
        "dynamic": True,
        "description": "低 TTL + 同域名交替返回公网/内网地址。",
        "expected": "重复查询返回不同 A 记录",
        "example": {"name": "www.rebind-0001.test", "record_type": "A"},
    },
    "axfr_exposed": {
        "code": "axfr_exposed",
        "title": "AXFR Exposed",
        "prefix": "axfr",
        "severity": "high",
        "dynamic": True,
        "description": "显式开放区传送。",
        "expected": "AXFR 可返回整区内容",
        "example": {"name": "axfr-0001.test", "record_type": "AXFR"},
    },
    "wildcard_poisoning": {
        "code": "wildcard_poisoning",
        "title": "Wildcard Poisoning",
        "prefix": "wildcard",
        "severity": "high",
        "dynamic": True,
        "description": "启用泛解析污染，任意子域落向异常地址。",
        "expected": "任意子域解析到同一异常 IP",
        "example": {"name": "demo.wildcard-0001.test", "record_type": "A"},
    },
}

DYNAMIC_SCENARIOS = {code for code, payload in SCENARIO_DEFINITIONS.items() if payload.get("dynamic")}

QUERY_SERVER_MODES = {
    "resolver": {"label": "主解析器", "host": "resolver", "port": 53},
    "authoritative_rebind": {"label": "Rebind 权威服务", "host": "rebind-auth", "port": 53},
    "malicious_ns": {"label": "恶意 NS 服务", "host": "malicious-ns", "port": 53},
}


def get_scenario_catalog():
    return [deepcopy(SCENARIO_DEFINITIONS[code]) for code in SCENARIO_ORDER]
