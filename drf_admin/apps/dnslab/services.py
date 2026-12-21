import json
import os
import re
import shutil
import subprocess
from datetime import datetime
from pathlib import Path

from dnslab.catalog import (
    DEFAULT_PORT,
    DEFAULT_SCALE,
    DYNAMIC_SCENARIOS,
    QUERY_SERVER_MODES,
    SCALE_PRESETS,
    SCENARIO_ORDER,
    STATIC_IPS,
    SUSPICIOUS_NS_NAMES,
    get_scenario_catalog,
)


ROOT_DIR = Path(__file__).resolve().parents[3]
DEPLOY_DIR = ROOT_DIR / "deploy" / "dns-threat-lab"
RUNTIME_DIR = DEPLOY_DIR / "runtime"
RESOLVER_DIR = RUNTIME_DIR / "resolver"
RESOLVER_ZONES_DIR = RESOLVER_DIR / "zones"
ROOT_DIR_RUNTIME = RUNTIME_DIR / "root"
ROOT_ZONES_DIR = ROOT_DIR_RUNTIME / "zones"
TLD_DIR = RUNTIME_DIR / "tld"
TLD_ZONES_DIR = TLD_DIR / "zones"
LOG_DIR = ROOT_DIR / "run_logs" / "dns-threat-lab"
COMPOSE_FILE = DEPLOY_DIR / "docker-compose.yml"
COMPOSE_PROJECT = os.getenv("DNSLAB_COMPOSE_PROJECT", "domain-risk-threat-lab")
STATE_FILE = LOG_DIR / "dns-lab-state.json"
EVENTS_FILE = LOG_DIR / "events.jsonl"
LAST_ERROR_FILE = LOG_DIR / "last_error.log"
METADATA_FILE = LOG_DIR / "metadata.json"
QUERY_HISTORY_FILE = LOG_DIR / "query_history.jsonl"

RELOAD_REQUIRED_SCENARIOS = {
    "tld_deleted",
    "tld_tampered",
    "empty_answer",
    "record_deletion",
    "ns_ip_hijack",
    "ns_name_hijack",
    "axfr_exposed",
    "wildcard_poisoning",
}

SECTION_RE = re.compile(r"^;; ([A-Z ]+) SECTION:")
STATUS_RE = re.compile(r"status:\s*([A-Z]+)", re.IGNORECASE)
QUERY_TIME_RE = re.compile(r"Query time:\s*(\d+)\s*msec", re.IGNORECASE)


def now_iso():
    return datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


def _runtime_backup_path(path):
    timestamp = datetime.utcnow().strftime("%Y%m%d%H%M%S")
    candidate = path.with_name("%s.unwritable-%s" % (path.name, timestamp))
    index = 1
    while candidate.exists():
        candidate = path.with_name("%s.unwritable-%s-%s" % (path.name, timestamp, index))
        index += 1
    return candidate


def _ensure_writable_runtime_dir(path):
    if path.exists() and not os.access(path, os.W_OK | os.X_OK):
        backup_path = _runtime_backup_path(path)
        try:
            path.rename(backup_path)
        except OSError as exc:
            raise PermissionError(
                "DNS 靶场运行目录不可写，且无法自动备份重建：%s；请将该目录属主调整为当前服务用户后重试。"
                % path
            ) from exc
    path.mkdir(parents=True, exist_ok=True)
    if not os.access(path, os.W_OK | os.X_OK):
        raise PermissionError("DNS 靶场运行目录不可写：%s" % path)


def ensure_directories():
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    _ensure_writable_runtime_dir(RESOLVER_DIR)
    _ensure_writable_runtime_dir(RESOLVER_ZONES_DIR)
    _ensure_writable_runtime_dir(ROOT_DIR_RUNTIME)
    _ensure_writable_runtime_dir(ROOT_ZONES_DIR)
    _ensure_writable_runtime_dir(TLD_DIR)
    _ensure_writable_runtime_dir(TLD_ZONES_DIR)


def default_state(scale=DEFAULT_SCALE):
    return {
        "scale": scale,
        "dynamic_states": {code: False for code in sorted(DYNAMIC_SCENARIOS)},
        "last_reload_at": None,
        "rebind_counter": 0,
        "updated_at": now_iso(),
    }


def save_state(state):
    ensure_directories()
    state["updated_at"] = now_iso()
    STATE_FILE.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")


def load_state():
    ensure_directories()
    if not STATE_FILE.exists():
        state = default_state()
        save_state(state)
        return state
    try:
        payload = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except (TypeError, ValueError):
        payload = default_state()
    state = default_state(payload.get("scale") or DEFAULT_SCALE)
    state["dynamic_states"].update(payload.get("dynamic_states") or {})
    state["last_reload_at"] = payload.get("last_reload_at")
    state["rebind_counter"] = int(payload.get("rebind_counter") or 0)
    state["updated_at"] = payload.get("updated_at") or now_iso()
    save_state(state)
    return state


def read_last_error():
    if not LAST_ERROR_FILE.exists():
        return ""
    return LAST_ERROR_FILE.read_text(encoding="utf-8").strip()


def write_last_error(message):
    ensure_directories()
    if not message:
        if LAST_ERROR_FILE.exists():
            LAST_ERROR_FILE.unlink()
        return
    LAST_ERROR_FILE.write_text(message, encoding="utf-8")


def append_event(action, message, scenario_code="", extra=None):
    ensure_directories()
    payload = {
        "timestamp": now_iso(),
        "action": action,
        "scenario": scenario_code,
        "message": message,
        "extra": extra or {},
    }
    with EVENTS_FILE.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, ensure_ascii=False) + "\n")


def read_recent_events(limit=20):
    if not EVENTS_FILE.exists():
        return []
    rows = []
    for line in EVENTS_FILE.read_text(encoding="utf-8").splitlines()[-limit:]:
        try:
            rows.append(json.loads(line))
        except ValueError:
            continue
    return rows[::-1]


def append_query_history(payload):
    ensure_directories()
    with QUERY_HISTORY_FILE.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, ensure_ascii=False) + "\n")


def read_recent_queries(limit=10):
    if not QUERY_HISTORY_FILE.exists():
        return []
    rows = []
    for line in QUERY_HISTORY_FILE.read_text(encoding="utf-8").splitlines()[-limit:]:
        try:
            rows.append(json.loads(line))
        except ValueError:
            continue
    return rows[::-1]


def format_domain(prefix, index, width=4, tld="test"):
    return "%s-%s.%s" % (prefix, str(index).zfill(width), tld)


def normalize_name(value):
    return str(value or "").strip().rstrip(".").lower()


def zone_serial():
    return datetime.utcnow().strftime("%y%m%d%H%M")


def render_zone(domain, ttl="300", ns_target=None, ns_ip=None, apex_ip=None, www_ip=None, wildcard_ip=None, extra_records=None):
    ns_target = ns_target or "ns1.%s." % domain
    lines = [
        "$TTL %s" % ttl,
        "@ IN SOA %s admin.%s. (" % (ns_target, domain),
        "  %s ; Serial" % zone_serial(),
        "  300 ; Refresh",
        "  120 ; Retry",
        "  86400 ; Expire",
        "  60 ) ; Minimum",
        "@ IN NS %s" % ns_target,
    ]
    if ns_target == "ns1.%s." % domain and ns_ip:
        lines.append("ns1 IN A %s" % ns_ip)
    if apex_ip:
        lines.append("@ IN A %s" % apex_ip)
    if www_ip:
        lines.append("www IN A %s" % www_ip)
    if wildcard_ip:
        lines.append("* IN A %s" % wildcard_ip)
    for record in extra_records or []:
        lines.append(record)
    return "\n".join(lines) + "\n"


def ensure_clean_runtime():
    ensure_directories()
    if RESOLVER_ZONES_DIR.exists():
        shutil.rmtree(str(RESOLVER_ZONES_DIR))
    RESOLVER_ZONES_DIR.mkdir(parents=True, exist_ok=True)
    if ROOT_ZONES_DIR.exists():
        shutil.rmtree(str(ROOT_ZONES_DIR))
    ROOT_ZONES_DIR.mkdir(parents=True, exist_ok=True)
    if TLD_ZONES_DIR.exists():
        shutil.rmtree(str(TLD_ZONES_DIR))
    TLD_ZONES_DIR.mkdir(parents=True, exist_ok=True)


def _load_demo_zone_specs():
    try:
        from dnslab.demo import get_demo_zone_specs

        return get_demo_zone_specs() or []
    except Exception:
        return []


def _build_demo_zone(domain, role, risk_type):
    if risk_type == "unreach":
        return {
            "kind": "forward",
            "forwarders": [STATIC_IPS["blackhole"]],
            "query": "any.%s A" % domain,
        }
    if risk_type == "no_service":
        return {
            "kind": "forward",
            "forwarders": [STATIC_IPS["no_service"]],
            "query": "any.%s A" % domain,
        }
    if risk_type == "refused":
        return {
            "kind": "master",
            "zone": render_zone(
                domain,
                ns_ip=STATIC_IPS["normal_ip"],
                apex_ip=STATIC_IPS["normal_ip"],
                www_ip=STATIC_IPS["normal_ip"],
            ),
            "allow_query_none": True,
            "query": "www.%s A" % domain,
        }
    if risk_type == "empty_answer":
        return {
            "kind": "master",
            "zone": render_zone(
                domain,
                ns_ip=STATIC_IPS["normal_ip"],
                apex_ip=STATIC_IPS["normal_ip"],
                www_ip=None,
                extra_records=['www IN TXT "empty-answer-marker"'],
            ),
            "query": "www.%s A" % domain,
        }
    if risk_type == "record_deletion":
        return {
            "kind": "master",
            "zone": render_zone(
                domain,
                ns_ip=STATIC_IPS["normal_ip"],
                apex_ip=STATIC_IPS["normal_ip"],
                www_ip=None,
            ),
            "query": "www.%s A" % domain,
        }
    if risk_type == "domain_answer_hijack":
        return {
            "kind": "master",
            "zone": render_zone(
                domain,
                ns_ip=STATIC_IPS["normal_ip"],
                apex_ip=STATIC_IPS["normal_ip"],
                www_ip=STATIC_IPS["malicious_ip"],
            ),
            "query": "www.%s A" % domain,
        }
    if risk_type == "ns_ip_hijack":
        return {
            "kind": "master",
            "zone": render_zone(
                domain,
                ns_ip=STATIC_IPS["malicious_ip"],
                apex_ip=STATIC_IPS["normal_ip"],
                www_ip=STATIC_IPS["normal_ip"],
            ),
            "query": "ns1.%s A" % domain,
        }
    if risk_type == "ns_name_hijack":
        suspicious_ns = SUSPICIOUS_NS_NAMES[abs(hash(domain)) % len(SUSPICIOUS_NS_NAMES)]
        return {
            "kind": "master",
            "zone": render_zone(
                domain,
                ns_target=suspicious_ns,
                ns_ip=None,
                apex_ip=STATIC_IPS["normal_ip"],
                www_ip=STATIC_IPS["normal_ip"],
            ),
            "query": "%s NS" % domain,
        }
    query_target = domain if role == "apex" else ("ns1.%s" % domain if role == "ns_host" else "www.%s" % domain)
    query_type = "NS" if role == "apex" else "A"
    return {
        "kind": "master",
        "zone": render_zone(
            domain,
            ns_ip=STATIC_IPS["normal_ip"],
            apex_ip=STATIC_IPS["normal_ip"],
            www_ip=STATIC_IPS["normal_ip"],
        ),
        "query": "%s %s" % (query_target, query_type),
    }


def _append_master_zone(resolver_conf, domain, zone_file, allow_query_none=False):
    resolver_conf.extend(
        [
            'zone "%s" {' % domain,
            '  type master;',
            '  file "/opt/dns-lab/zones/%s";' % zone_file,
            '  allow-query { none; };' if allow_query_none else '  allow-query { any; };',
            '  allow-transfer { none; };',
            '};',
            '',
        ]
    )


def _delegation_ns_for_domain(domain, risk_type="", dynamic_states=None):
    dynamic_states = dynamic_states or {}
    if risk_type == "ns_name_hijack" and dynamic_states.get("ns_name_hijack"):
        suffix = sum(ord(ch) for ch in domain) % len(SUSPICIOUS_NS_NAMES)
        return SUSPICIOUS_NS_NAMES[suffix].rstrip(".")
    return "ns1.%s" % domain


def _delegation_ip_for_domain(domain, risk_type="", dynamic_states=None):
    dynamic_states = dynamic_states or {}
    if risk_type == "unreach":
        return STATIC_IPS["blackhole"]
    if risk_type == "no_service":
        return STATIC_IPS["no_service"]
    if risk_type == "dns_rebind":
        return STATIC_IPS["rebind"]
    if risk_type == "ns_ip_hijack" and dynamic_states.get("ns_ip_hijack"):
        return STATIC_IPS["malicious_ip"]
    if risk_type == "ns_name_hijack" and dynamic_states.get("ns_name_hijack"):
        return STATIC_IPS["malicious"]
    return STATIC_IPS["resolver"]


def _append_lab_tld_delegation(delegations, domain, risk_type="", dynamic_states=None):
    domain = normalize_name(domain)
    if not domain.endswith(".test"):
        return
    delegations[domain] = {
        "ns": _delegation_ns_for_domain(domain, risk_type, dynamic_states),
        "ip": _delegation_ip_for_domain(domain, risk_type, dynamic_states),
    }


def _write_lab_root_and_tld_configs(delegations, dynamic_states=None, extra_tld_delegations=None):
    dynamic_states = dynamic_states or {}
    extra_tld_delegations = extra_tld_delegations or {}
    root_conf = [
        'options {',
        '  directory "/tmp";',
        '  recursion no;',
        '  allow-query { any; };',
        '  listen-on port 53 { any; };',
        '  listen-on-v6 { none; };',
        '  dnssec-validation no;',
        '};',
        'zone "." {',
        '  type master;',
        '  file "/opt/dns-lab/zones/root.zone";',
        '};',
        '',
    ]
    root_zone = [
        "$TTL 300",
        ". IN SOA ns-root.lab. admin.lab. (",
        "  %s ; Serial" % zone_serial(),
        "  300 ; Refresh",
        "  120 ; Retry",
        "  86400 ; Expire",
        "  60 ) ; Minimum",
        ". IN NS ns-root.lab.",
        "ns-root.lab. IN A %s" % STATIC_IPS["lab_root"],
        "test. IN NS ns1.test.",
        "ns1.test. IN A %s" % STATIC_IPS["lab_tld"],
    ]
    # 根区 TLD 删除/篡改场景：只影响专用 TLD，避免破坏 test TLD 下的其它场景
    if not dynamic_states.get("tld_deleted"):
        root_zone.append("tlddel. IN NS ns1.tlddel.")
        root_zone.append("ns1.tlddel. IN A %s" % STATIC_IPS["lab_tld"])
    if not dynamic_states.get("tld_tampered"):
        root_zone.append("tldtamper. IN NS ns1.tldtamper.")
        root_zone.append("ns1.tldtamper. IN A %s" % STATIC_IPS["lab_tld"])
    else:
        root_zone.append("tldtamper. IN NS ns1.evil-lab.")
        root_zone.append("ns1.evil-lab. IN A %s" % STATIC_IPS["malicious"])

    tld_conf = [
        'options {',
        '  directory "/tmp";',
        '  recursion no;',
        '  allow-query { any; };',
        '  listen-on port 53 { any; };',
        '  listen-on-v6 { none; };',
        '  dnssec-validation no;',
        '};',
    ]
    for zone_name in ("test", "tlddel", "tldtamper"):
        tld_conf.extend(
            [
                'zone "%s" {' % zone_name,
                '  type master;',
                '  file "/opt/dns-lab/zones/%s.zone";' % zone_name,
                '};',
            ]
        )
    tld_conf.append("")
    tld_zone = [
        "$TTL 300",
        "test. IN SOA ns1.test. admin.test. (",
        "  %s ; Serial" % zone_serial(),
        "  300 ; Refresh",
        "  120 ; Retry",
        "  86400 ; Expire",
        "  60 ) ; Minimum",
        "test. IN NS ns1.test.",
        "ns1.test. IN A %s" % STATIC_IPS["lab_tld"],
    ]
    for domain, payload in sorted(delegations.items()):
        ns_name = str(payload.get("ns") or "ns1.%s" % domain).rstrip(".")
        ns_ip = str(payload.get("ip") or STATIC_IPS["resolver"])
        tld_zone.append("%s. IN NS %s." % (domain, ns_name))
        tld_zone.append("%s. IN A %s" % (ns_name, ns_ip))
    ROOT_DIR_RUNTIME.joinpath("named.conf").write_text("\n".join(root_conf), encoding="utf-8")
    ROOT_ZONES_DIR.joinpath("root.zone").write_text("\n".join(root_zone) + "\n", encoding="utf-8")
    TLD_DIR.joinpath("named.conf").write_text("\n".join(tld_conf), encoding="utf-8")
    TLD_ZONES_DIR.joinpath("test.zone").write_text("\n".join(tld_zone) + "\n", encoding="utf-8")
    for zone_name in ("tlddel", "tldtamper"):
        zone_lines = [
            "$TTL 300",
            "%s. IN SOA ns1.%s. admin.%s. (" % (zone_name, zone_name, zone_name),
            "  %s ; Serial" % zone_serial(),
            "  300 ; Refresh",
            "  120 ; Retry",
            "  86400 ; Expire",
            "  60 ) ; Minimum",
            "%s. IN NS ns1.%s." % (zone_name, zone_name),
            "ns1.%s. IN A %s" % (zone_name, STATIC_IPS["lab_tld"]),
        ]
        for domain, ns_name, ns_ip in extra_tld_delegations.get(zone_name) or []:
            zone_lines.append("%s. IN NS %s." % (domain, ns_name))
            zone_lines.append("%s. IN A %s" % (ns_name, ns_ip))
        TLD_ZONES_DIR.joinpath("%s.zone" % zone_name).write_text("\n".join(zone_lines) + "\n", encoding="utf-8")


def _append_forward_zone(resolver_conf, domain, forwarders):
    resolver_conf.extend(
        [
            'zone "%s" {' % domain,
            '  type forward;',
            '  forwarders { %s; };' % " ".join(str(item) for item in (forwarders or [])),
            '  forward only;',
            '};',
            '',
        ]
    )


def generate_named_conf(scale, state):
    preset = SCALE_PRESETS[scale]
    normal_count = preset["normal"]
    threat_count = preset["threat"]
    dynamic_states = state["dynamic_states"]

    resolver_conf = [
        'options {',
        '  directory "/tmp";',
        '  recursion yes;',
        '  allow-query { any; };',
        '  allow-recursion { any; };',
        '  listen-on port 53 { any; };',
        '  listen-on-v6 { none; };',
        '  auth-nxdomain no;',
        '  dnssec-validation no;',
        '};',
        '',
    ]
    query_data = []
    tld_delegations = {}
    metadata = {
        "scale": scale,
        "generated_at": now_iso(),
        "normal_count": normal_count,
        "threat_count": threat_count,
        "samples": {code: [] for code in SCENARIO_ORDER},
    }

    for index in range(1, normal_count + 1):
        domain = format_domain("normal", index, width=5 if normal_count > 9999 else 4)
        _append_lab_tld_delegation(tld_delegations, domain, "normal", dynamic_states)
        zone_file = "%s.zone" % domain
        RESOLVER_ZONES_DIR.joinpath(zone_file).write_text(
            render_zone(
                domain,
                ns_ip=STATIC_IPS["normal_ip"],
                apex_ip=STATIC_IPS["normal_ip"],
                www_ip=STATIC_IPS["normal_ip"],
                extra_records=["mail IN A %s" % STATIC_IPS["normal_ip"]],
            ),
            encoding="utf-8",
        )
        resolver_conf.extend(
            [
                'zone "%s" {' % domain,
                '  type master;',
                '  file "/opt/dns-lab/zones/%s";' % zone_file,
                '  allow-transfer { none; };',
                '};',
                '',
            ]
        )
        query_data.append("www.%s A" % domain)
        if len(metadata["samples"]["normal"]) < 3:
            metadata["samples"]["normal"].append("www.%s" % domain)

    for index in range(1, threat_count + 1):
        domain = format_domain("unreach", index)
        _append_lab_tld_delegation(tld_delegations, domain, "unreach", dynamic_states)
        metadata["samples"]["unreach"].append("any.%s" % domain)
        resolver_conf.extend(
            [
                'zone "%s" {' % domain,
                '  type forward;',
                '  forwarders { %s; };' % STATIC_IPS["blackhole"],
                '  forward only;',
                '};',
                '',
            ]
        )
        query_data.append("any.%s A" % domain)

    for index in range(1, threat_count + 1):
        domain = format_domain("no-service", index)
        _append_lab_tld_delegation(tld_delegations, domain, "no_service", dynamic_states)
        metadata["samples"]["no_service"].append("any.%s" % domain)
        resolver_conf.extend(
            [
                'zone "%s" {' % domain,
                '  type forward;',
                '  forwarders { %s; };' % STATIC_IPS["no_service"],
                '  forward only;',
                '};',
                '',
            ]
        )
        query_data.append("any.%s A" % domain)

    extra_tld_delegations = {"tlddel": [], "tldtamper": []}
    for index in range(1, threat_count + 1):
        domain = format_domain("tlddel", index, tld="tlddel")
        zone_file = "%s.zone" % domain
        RESOLVER_ZONES_DIR.joinpath(zone_file).write_text(
            render_zone(
                domain,
                ns_ip=STATIC_IPS["normal_ip"],
                apex_ip=STATIC_IPS["normal_ip"],
                www_ip=STATIC_IPS["normal_ip"],
            ),
            encoding="utf-8",
        )
        resolver_conf.extend(
            [
                'zone "%s" {' % domain,
                '  type master;',
                '  file "/opt/dns-lab/zones/%s";' % zone_file,
                '  allow-transfer { none; };',
                '};',
                '',
            ]
        )
        extra_tld_delegations["tlddel"].append((domain, "ns1.%s" % domain, STATIC_IPS["resolver"]))
        metadata["samples"]["tld_deleted"].append("www.%s" % domain)
        query_data.append("www.%s A" % domain)

    for index in range(1, threat_count + 1):
        domain = format_domain("tldtamper", index, tld="tldtamper")
        zone_file = "%s.zone" % domain
        RESOLVER_ZONES_DIR.joinpath(zone_file).write_text(
            render_zone(
                domain,
                ns_ip=STATIC_IPS["normal_ip"],
                apex_ip=STATIC_IPS["normal_ip"],
                www_ip=STATIC_IPS["normal_ip"],
            ),
            encoding="utf-8",
        )
        resolver_conf.extend(
            [
                'zone "%s" {' % domain,
                '  type master;',
                '  file "/opt/dns-lab/zones/%s";' % zone_file,
                '  allow-transfer { none; };',
                '};',
                '',
            ]
        )
        extra_tld_delegations["tldtamper"].append((domain, "ns1.%s" % domain, STATIC_IPS["resolver"]))
        metadata["samples"]["tld_tampered"].append("www.%s" % domain)
        query_data.append("www.%s A" % domain)

    for index in range(1, threat_count + 1):
        domain = format_domain("refused", index)
        _append_lab_tld_delegation(tld_delegations, domain, "refused", dynamic_states)
        zone_file = "%s.zone" % domain
        RESOLVER_ZONES_DIR.joinpath(zone_file).write_text(
            render_zone(
                domain,
                ns_ip=STATIC_IPS["normal_ip"],
                apex_ip=STATIC_IPS["normal_ip"],
                www_ip=STATIC_IPS["normal_ip"],
            ),
            encoding="utf-8",
        )
        resolver_conf.extend(
            [
                'zone "%s" {' % domain,
                '  type master;',
                '  file "/opt/dns-lab/zones/%s";' % zone_file,
                '  allow-query { none; };',
                '  allow-transfer { none; };',
                '};',
                '',
            ]
        )
        metadata["samples"]["refused"].append("www.%s" % domain)
        query_data.append("www.%s A" % domain)

    for index in range(1, threat_count + 1):
        domain = format_domain("empty", index)
        _append_lab_tld_delegation(tld_delegations, domain, "empty_answer", dynamic_states)
        zone_file = "%s.zone" % domain
        RESOLVER_ZONES_DIR.joinpath(zone_file).write_text(
            render_zone(
                domain,
                ns_ip=STATIC_IPS["normal_ip"],
                apex_ip=STATIC_IPS["normal_ip"],
                www_ip=None if dynamic_states["empty_answer"] else STATIC_IPS["normal_ip"],
                extra_records=['www IN TXT "empty-answer-marker"'] if dynamic_states["empty_answer"] else None,
            ),
            encoding="utf-8",
        )
        resolver_conf.extend(
            [
                'zone "%s" {' % domain,
                '  type master;',
                '  file "/opt/dns-lab/zones/%s";' % zone_file,
                '  allow-transfer { none; };',
                '};',
                '',
            ]
        )
        metadata["samples"]["empty_answer"].append("www.%s" % domain)
        query_data.append("www.%s A" % domain)

    for index in range(1, threat_count + 1):
        domain = format_domain("deleted", index)
        _append_lab_tld_delegation(tld_delegations, domain, "record_deletion", dynamic_states)
        zone_file = "%s.zone" % domain
        RESOLVER_ZONES_DIR.joinpath(zone_file).write_text(
            render_zone(
                domain,
                ns_ip=STATIC_IPS["normal_ip"],
                apex_ip=STATIC_IPS["normal_ip"],
                www_ip=None if dynamic_states["record_deletion"] else "1.1.1.1",
            ),
            encoding="utf-8",
        )
        resolver_conf.extend(
            [
                'zone "%s" {' % domain,
                '  type master;',
                '  file "/opt/dns-lab/zones/%s";' % zone_file,
                '  allow-transfer { none; };',
                '};',
                '',
            ]
        )
        metadata["samples"]["record_deletion"].append("www.%s" % domain)
        query_data.append("www.%s A" % domain)

    for index in range(1, threat_count + 1):
        domain = format_domain("ns-ip", index)
        _append_lab_tld_delegation(tld_delegations, domain, "ns_ip_hijack", dynamic_states)
        zone_file = "%s.zone" % domain
        RESOLVER_ZONES_DIR.joinpath(zone_file).write_text(
            render_zone(
                domain,
                ns_ip=STATIC_IPS["malicious_ip"] if dynamic_states["ns_ip_hijack"] else STATIC_IPS["normal_ip"],
                apex_ip=STATIC_IPS["normal_ip"],
                www_ip=STATIC_IPS["normal_ip"],
            ),
            encoding="utf-8",
        )
        resolver_conf.extend(
            [
                'zone "%s" {' % domain,
                '  type master;',
                '  file "/opt/dns-lab/zones/%s";' % zone_file,
                '  allow-transfer { none; };',
                '};',
                '',
            ]
        )
        metadata["samples"]["ns_ip_hijack"].append("ns1.%s" % domain)
        query_data.append("ns1.%s A" % domain)

    for index in range(1, threat_count + 1):
        domain = format_domain("ns-name", index)
        _append_lab_tld_delegation(tld_delegations, domain, "ns_name_hijack", dynamic_states)
        zone_file = "%s.zone" % domain
        suspicious_ns = SUSPICIOUS_NS_NAMES[(index - 1) % len(SUSPICIOUS_NS_NAMES)]
        RESOLVER_ZONES_DIR.joinpath(zone_file).write_text(
            render_zone(
                domain,
                ns_target=suspicious_ns if dynamic_states["ns_name_hijack"] else "ns1.%s." % domain,
                ns_ip=None if dynamic_states["ns_name_hijack"] else STATIC_IPS["normal_ip"],
                apex_ip=STATIC_IPS["normal_ip"],
                www_ip=STATIC_IPS["normal_ip"],
            ),
            encoding="utf-8",
        )
        resolver_conf.extend(
            [
                'zone "%s" {' % domain,
                '  type master;',
                '  file "/opt/dns-lab/zones/%s";' % zone_file,
                '  allow-transfer { none; };',
                '};',
                '',
            ]
        )
        metadata["samples"]["ns_name_hijack"].append(domain)
        query_data.append("%s NS" % domain)

    for index in range(1, threat_count + 1):
        domain = format_domain("rebind", index)
        _append_lab_tld_delegation(tld_delegations, domain, "dns_rebind", dynamic_states)
        metadata["samples"]["dns_rebind"].append("www.%s" % domain)
        resolver_conf.extend(
            [
                'zone "%s" {' % domain,
                '  type forward;',
                '  forwarders { %s; };' % STATIC_IPS["rebind"],
                '  forward only;',
                '};',
                '',
            ]
        )
        query_data.append("www.%s A" % domain)

    for index in range(1, threat_count + 1):
        domain = format_domain("axfr", index)
        _append_lab_tld_delegation(tld_delegations, domain, "axfr_exposed", dynamic_states)
        zone_file = "%s.zone" % domain
        RESOLVER_ZONES_DIR.joinpath(zone_file).write_text(
            render_zone(
                domain,
                ns_ip=STATIC_IPS["normal_ip"],
                apex_ip=STATIC_IPS["normal_ip"],
                www_ip=STATIC_IPS["normal_ip"],
                extra_records=[
                    "mail IN A 203.0.113.10",
                    "vpn IN A 10.0.0.5",
                    'txt IN TXT "dns-lab-secret"',
                ],
            ),
            encoding="utf-8",
        )
        resolver_conf.extend(
            [
                'zone "%s" {' % domain,
                '  type master;',
                '  file "/opt/dns-lab/zones/%s";' % zone_file,
                '  allow-transfer { %s; };' % ("any" if dynamic_states["axfr_exposed"] else "none"),
                '};',
                '',
            ]
        )
        metadata["samples"]["axfr_exposed"].append(domain)
        query_data.append("%s AXFR" % domain)

    for index in range(1, threat_count + 1):
        domain = format_domain("wildcard", index)
        _append_lab_tld_delegation(tld_delegations, domain, "wildcard_poisoning", dynamic_states)
        zone_file = "%s.zone" % domain
        RESOLVER_ZONES_DIR.joinpath(zone_file).write_text(
            render_zone(
                domain,
                ttl="120" if dynamic_states["wildcard_poisoning"] else "300",
                ns_ip=STATIC_IPS["normal_ip"],
                apex_ip=STATIC_IPS["normal_ip"],
                www_ip=STATIC_IPS["normal_ip"],
                wildcard_ip=STATIC_IPS["wildcard_ip"] if dynamic_states["wildcard_poisoning"] else None,
            ),
            encoding="utf-8",
        )
        resolver_conf.extend(
            [
                'zone "%s" {' % domain,
                '  type master;',
                '  file "/opt/dns-lab/zones/%s";' % zone_file,
                '  allow-transfer { none; };',
                '};',
                '',
            ]
        )
        metadata["samples"]["wildcard_poisoning"].append("demo.%s" % domain)
        query_data.append("demo.%s A" % domain)

    for suspicious_domain in ("bad-actor.lab", "hacker-server.lab", "mining-pool.lab"):
        resolver_conf.extend(
            [
                'zone "%s" {' % suspicious_domain,
                '  type forward;',
                '  forwarders { %s; };' % STATIC_IPS["malicious"],
                '  forward only;',
                '};',
                '',
            ]
        )

    demo_specs = _load_demo_zone_specs()
    for item in demo_specs:
        domain = normalize_name(item.get("domain") or "")
        role = str(item.get("role") or "web")
        risk_type = str(item.get("riskType") or "normal")
        if not domain:
            continue
        _append_lab_tld_delegation(tld_delegations, domain, risk_type, dynamic_states)
        zone_file = "%s.zone" % domain
        demo_zone = _build_demo_zone(domain, role, risk_type)
        if demo_zone["kind"] == "forward":
            _append_forward_zone(resolver_conf, domain, demo_zone.get("forwarders") or [])
        else:
            RESOLVER_ZONES_DIR.joinpath(zone_file).write_text(demo_zone["zone"], encoding="utf-8")
            _append_master_zone(
                resolver_conf,
                domain,
                zone_file,
                allow_query_none=bool(demo_zone.get("allow_query_none")),
            )
        query_data.append(demo_zone["query"])

    _write_lab_root_and_tld_configs(tld_delegations, dynamic_states=dynamic_states, extra_tld_delegations=extra_tld_delegations)
    RESOLVER_DIR.joinpath("named.conf").write_text("\n".join(resolver_conf), encoding="utf-8")
    RUNTIME_DIR.joinpath("query_data.txt").write_text("\n".join(query_data) + "\n", encoding="utf-8")
    METADATA_FILE.write_text(json.dumps(metadata, ensure_ascii=False, indent=2), encoding="utf-8")
    return metadata


def regenerate_artifacts(scale=None, state=None):
    ensure_clean_runtime()
    state = state or load_state()
    target_scale = scale or state["scale"] or DEFAULT_SCALE
    state["scale"] = target_scale
    save_state(state)
    return generate_named_conf(target_scale, state)


def compose_command(*args):
    return ["docker", "compose", "-f", str(COMPOSE_FILE), *args]


def run_process(command, check=True, timeout=60):
    try:
        completed = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    except FileNotFoundError:
        message = "本地环境缺少 Docker 或 docker compose，DNS 靶场无法执行该操作"
        write_last_error(message)
        raise RuntimeError(message)
    except subprocess.TimeoutExpired:
        message = "DNS 靶场命令执行超时: %s" % " ".join(map(str, command))
        write_last_error(message)
        raise RuntimeError(message)
    if check and completed.returncode != 0:
        message = (completed.stderr or completed.stdout or "command failed").strip()
        write_last_error(message)
        raise RuntimeError(message)
    return completed


def parse_compose_json(text):
    text = (text or "").strip()
    if not text:
        return []
    try:
        payload = json.loads(text)
        if isinstance(payload, list):
            return payload
        if isinstance(payload, dict):
            return [payload]
    except ValueError:
        pass
    rows = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except ValueError:
            continue
    return rows


def get_compose_ps():
    if not COMPOSE_FILE.exists():
        return []
    completed = run_process(compose_command("ps", "--format", "json"), check=False)
    if completed.returncode != 0:
        return []
    return parse_compose_json(completed.stdout)


def is_running():
    rows = get_compose_ps()
    return any(str(item.get("Service")) == "resolver" and str(item.get("State", "")).lower() == "running" for item in rows)


def restart_resolver():
    if not is_running():
        return
    for service_name in ("resolver", "lab-root", "lab-root-2", "lab-tld"):
        container_name = "%s-%s-1" % (COMPOSE_PROJECT, service_name)
        completed = run_process(["docker", "kill", "--signal=HUP", container_name], check=False, timeout=10)
        if completed.returncode != 0:
            completed = run_process(compose_command("restart", service_name), check=False, timeout=30)
        if completed.returncode != 0:
            message = (completed.stderr or completed.stdout or "%s restart failed" % service_name).strip()
            write_last_error(message)
            raise RuntimeError(message)
    state = load_state()
    state["last_reload_at"] = now_iso()
    save_state(state)
    append_event("reload", "解析器已重启并重新加载配置")
    write_last_error("")


def start_lab(scale=None):
    state = load_state()
    if scale:
        state["scale"] = scale
        save_state(state)
    regenerate_artifacts(state["scale"], state=state)
    run_process(compose_command("up", "-d", "--build", "--remove-orphans"), timeout=180)
    state = load_state()
    state["last_reload_at"] = now_iso()
    save_state(state)
    append_event("start", "DNS 靶场已启动", extra={"scale": state["scale"]})
    write_last_error("")


def stop_lab():
    completed = run_process(compose_command("down", "--remove-orphans"), check=False)
    if completed.returncode != 0:
        message = (completed.stderr or completed.stdout or "compose down failed").strip()
        write_last_error(message)
        raise RuntimeError(message)
    append_event("stop", "DNS 靶场已停止")


def reset_lab(scale=None):
    state = default_state(scale or load_state()["scale"])
    save_state(state)
    regenerate_artifacts(state["scale"], state=state)
    append_event("reset", "DNS 靶场已恢复到基线状态", extra={"scale": state["scale"]})
    if is_running():
        restart_resolver()
    write_last_error("")
    return state


def set_dynamic_scenario(scenario_code, active):
    if scenario_code not in DYNAMIC_SCENARIOS:
        raise ValueError("unsupported dynamic scenario")
    state = load_state()
    state["dynamic_states"][scenario_code] = active
    if scenario_code == "dns_rebind" and not active:
        state["rebind_counter"] = 0
    save_state(state)
    regenerate_artifacts(state["scale"], state=state)
    append_event(
        "activate" if active else "restore",
        "%s -> %s" % (scenario_code, "active" if active else "normal"),
        scenario_code=scenario_code,
    )
    if scenario_code in RELOAD_REQUIRED_SCENARIOS and is_running():
        restart_resolver()
    write_last_error("")
    return state


def build_scenarios_payload(state):
    metadata = {}
    if METADATA_FILE.exists():
        try:
            metadata = json.loads(METADATA_FILE.read_text(encoding="utf-8"))
        except ValueError:
            metadata = {}
    samples = metadata.get("samples") or {}
    scenarios = []
    for item in get_scenario_catalog():
        item["active"] = bool(state["dynamic_states"].get(item["code"])) if item.get("dynamic") else True
        item["sampleTargets"] = samples.get(item["code"], [])[:3]
        scenarios.append(item)
    return scenarios


def get_meta_payload():
    # 只读元数据接口：不能在这里重建 runtime（会删除并重写 zone 文件，既慢又会污染仓库/运行目录）
    state = load_state()
    return {
        "labName": "DNS Threat Lab",
        "baseUrl": "127.0.0.1:%s" % DEFAULT_PORT,
        "defaultPort": DEFAULT_PORT,
        "composeFile": str(COMPOSE_FILE),
        "scales": list(SCALE_PRESETS.keys()),
        "defaultScale": state["scale"],
        "queryDefaults": {
            "transport": "udp",
            "record_type": "A",
            "server_mode": "resolver",
            "edns": True,
            "dnssec": False,
        },
        "serverModes": [
            {"code": code, "name": payload["label"]}
            for code, payload in QUERY_SERVER_MODES.items()
        ],
        "scenarios": build_scenarios_payload(state),
        "samplesPath": str(RUNTIME_DIR.joinpath("query_data.txt")),
    }


def get_status_payload():
    state = load_state()
    containers = get_compose_ps()
    demo_run = None
    demo_timeline = []
    demo_events = []
    try:
        from dnslab.demo import build_demo_run_payload, get_active_demo_run, list_demo_events

        current_run = get_active_demo_run()
        if current_run:
            demo_run = build_demo_run_payload(current_run)
            demo_timeline = demo_run.get("eventTimeline") or []
        demo_events = list_demo_events(limit=8)
    except Exception:
        demo_run = None
        demo_timeline = []
        demo_events = []
    return {
        "running": is_running(),
        "scale": state["scale"],
        "lastReloadAt": state["last_reload_at"],
        "activeScenarios": [code for code, enabled in state["dynamic_states"].items() if enabled],
        "containers": [
            {
                "service": item.get("Service") or item.get("Name"),
                "state": item.get("State"),
                "health": item.get("Health"),
                "publishers": item.get("Publishers") or [],
            }
            for item in containers
        ],
        "scenarios": build_scenarios_payload(state),
        "recentEvents": read_recent_events(),
        "recentQueries": read_recent_queries(),
        "latestError": read_last_error(),
        "activeDemoRun": demo_run,
        "demoTimeline": demo_timeline,
        "latestDemoEvents": demo_events,
    }


def build_dig_command(name, record_type, transport, server_mode, edns=True, dnssec=False):
    target = QUERY_SERVER_MODES[server_mode]
    command = [
        "docker",
        "compose",
        "-f",
        str(COMPOSE_FILE),
        "exec",
        "-T",
        "query",
        "dig",
        "@%s" % target["host"],
        "-p",
        str(target["port"]),
        name,
        record_type,
        "+time=2",
        "+tries=1",
        "+nocookie",
    ]
    if transport == "tcp":
        command.append("+tcp")
    if not edns:
        command.append("+noedns")
    if dnssec:
        command.append("+dnssec")
    return command


def parse_dig_output(output):
    lines = output.splitlines()
    sections = {"ANSWER": [], "AUTHORITY": [], "ADDITIONAL": []}
    current_section = None
    rcode = ""
    latency_ms = None
    for line in lines:
        status_match = STATUS_RE.search(line)
        if status_match:
            rcode = status_match.group(1).upper()
        latency_match = QUERY_TIME_RE.search(line)
        if latency_match:
            latency_ms = int(latency_match.group(1))
        section_match = SECTION_RE.match(line.strip())
        if section_match:
            current_section = section_match.group(1).split()[0]
            continue
        if line.startswith(";;"):
            continue
        if current_section in sections and line.strip():
            sections[current_section].append(line.strip())
    return {
        "rcode": rcode or "UNKNOWN",
        "answer": sections["ANSWER"],
        "authority": sections["AUTHORITY"],
        "additional": sections["ADDITIONAL"],
        "latency_ms": latency_ms,
    }


def run_query(name, record_type, transport, server_mode, edns=True, dnssec=False):
    if not is_running():
        raise RuntimeError("DNS 靶场尚未启动")
    completed = run_process(build_dig_command(name, record_type, transport, server_mode, edns=edns, dnssec=dnssec), check=False)
    output = (completed.stdout or "") + ("\n" + completed.stderr if completed.stderr else "")
    payload = {
        "name": name,
        "record_type": record_type,
        "transport": transport,
        "server_mode": server_mode,
        "edns": edns,
        "dnssec": dnssec,
        "raw_output": output.strip(),
        "success": completed.returncode in (0, 9),
    }
    payload.update(parse_dig_output(output))
    append_query_history(
        {
            "timestamp": now_iso(),
            "name": name,
            "record_type": record_type,
            "server_mode": server_mode,
            "rcode": payload["rcode"],
            "latency_ms": payload["latency_ms"],
        }
    )
    if completed.returncode not in (0, 9):
        write_last_error(output.strip())
    else:
        write_last_error("")
    return payload
