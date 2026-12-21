import json
import random
import time
from collections import OrderedDict
from datetime import timedelta
from uuid import uuid4

from django.contrib.auth import get_user_model
from django.db import connection
from django.db import transaction
from django.db.models import Avg, Count, Q
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from dnslab.catalog import STATIC_IPS, SUSPICIOUS_NS_NAMES
from dnsrisk.models import (
    DnsBatchScanJob,
    DnsBatchScanResult,
    DnsLabDemoMutationEvent,
    DnsLabDemoRun,
    DnsMidtermReviewRound,
    DnsMidtermReviewRun,
    DnsMidtermReviewSample,
    DnsMidtermReviewStepRecord,
    DnsObservationMethodEvidence,
    DnsObservationSnapshot,
    DnsObservationRecord,
    DnsRiskVerdictLatest,
    DnsOwnershipMonitorProfile,
    DnsTrustDomain,
    DnsTrustHost,
    DnsTrustRecordBaseline,
    DnsTrustTldBaseline,
)
from dnsrisk.services import (
    create_monitor_profile,
    get_method_label_by_code,
    get_method_code_by_risk,
    json_dumps,
    normalize_name,
    run_due_monitor_profiles,
)
from dnsrisk.services import create_scan_job, get_dnsrisk_egress_version
from dnslab.services import get_status_payload


DEMO_HOST_COUNT = 200
DEMO_ABNORMAL_HOSTS_PER_RISK = 3
DEMO_NORMAL_HOST_COUNT = 179
DEMO_PULSE_INTERVAL_SECONDS = 15
DEMO_MONITOR_INTERVAL_SECONDS = 30
DEMO_MONITOR_CONCURRENCY = 8
DEMO_TARGET_DETECTION_SECONDS = 120
DEMO_DETECTION_OVERDUE_SECONDS = 120
MIDTERM_REVIEW_POLL_INTERVAL_SECONDS = 10
DEMO_RISK_WINDOW_START_SECONDS = 180
DEMO_RISK_WINDOW_END_SECONDS = 300
DEMO_RESOLVER_IP = "10.250.30.53"
DEMO_DOMAIN_OWNER = "__dnslab_demo__"
DEMO_DOMAIN_PREFIX = "demo-video"

DEMO_DYNAMIC_RISKS = [
    "unreach",
    "no_service",
    "tld_deleted",
    "tld_tampered",
    "ns_ip_hijack",
    "ns_name_hijack",
    "domain_answer_hijack",
]

DEMO_RISK_LABELS = {
    "normal": "正常域名",
    "unreach": "根服务孤立/致盲：根服务器网络不可达",
    "no_service": "根服务孤立/致盲：根服务器服务不可用",
    "tld_deleted": "顶级域消失：根区顶级域被删除",
    "tld_tampered": "顶级域消失：根区顶级域被篡改",
    "ns_ip_hijack": "重要域名劫持：NS 地址被篡改",
    "ns_name_hijack": "重要域名劫持：NS 名称被篡改",
    "domain_answer_hijack": "重要域名劫持：权威应答内容或注册信息被篡改",
    # 历史数据兼容标签
    "refused": "顶级域服务器拒绝服务（历史）",
    "empty_answer": "顶级域服务器空应答（历史）",
    "record_deletion": "顶级域服务器删除主域名（历史）",
}

DEMO_ROLE_WEB = "web"
DEMO_ROLE_NS_HOST = "ns_host"
DEMO_ROLE_APEX = "apex"

DEMO_ROLE_BY_RISK = {
    "unreach": DEMO_ROLE_WEB,
    "no_service": DEMO_ROLE_WEB,
    "tld_deleted": DEMO_ROLE_WEB,
    "tld_tampered": DEMO_ROLE_WEB,
    "refused": DEMO_ROLE_WEB,
    "empty_answer": DEMO_ROLE_WEB,
    "record_deletion": DEMO_ROLE_WEB,
    "ns_ip_hijack": DEMO_ROLE_NS_HOST,
    "ns_name_hijack": DEMO_ROLE_APEX,
    "domain_answer_hijack": DEMO_ROLE_WEB,
    "normal": DEMO_ROLE_WEB,
}

DEMO_RUN_ACTIVE_STATUSES = {
    DnsLabDemoRun.STATUS_PENDING,
    DnsLabDemoRun.STATUS_RUNNING,
    DnsLabDemoRun.STATUS_COMPLETED,
    DnsLabDemoRun.STATUS_FAILED,
}

MIDTERM_REVIEW_POSITIVE_SAMPLE_COUNT = 210
MIDTERM_REVIEW_POSITIVE_SAMPLES_PER_ROUND = len(DEMO_DYNAMIC_RISKS) * DEMO_ABNORMAL_HOSTS_PER_RISK
MIDTERM_REVIEW_ROUND_COUNT = (MIDTERM_REVIEW_POSITIVE_SAMPLE_COUNT + MIDTERM_REVIEW_POSITIVE_SAMPLES_PER_ROUND - 1) // MIDTERM_REVIEW_POSITIVE_SAMPLES_PER_ROUND
MIDTERM_REVIEW_NEGATIVE_CASE_COUNT = 5
MIDTERM_REVIEW_NEGATIVE_SAMPLES_PER_CASE = 1
MIDTERM_REVIEW_TOTAL_SAMPLE_COUNT = MIDTERM_REVIEW_POSITIVE_SAMPLE_COUNT + (MIDTERM_REVIEW_NEGATIVE_CASE_COUNT * MIDTERM_REVIEW_NEGATIVE_SAMPLES_PER_CASE)
MIDTERM_REVIEW_ACC_THRESHOLD = 80
MIDTERM_REVIEW_TIME_THRESHOLD_SECONDS = 120
MIDTERM_REVIEW_METHOD_THRESHOLD = 3

MIDTERM_RISK_CASES = [
    ("DNS-RISK-01", "unreach", "根服务器网络不可达"),
    ("DNS-RISK-02", "no_service", "根服务器服务不可用"),
    ("DNS-RISK-03", "tld_deleted", "根区顶级域被删除"),
    ("DNS-RISK-04", "tld_tampered", "根区顶级域被篡改"),
    ("DNS-RISK-05", "ns_ip_hijack", "重要域服务器篡改NS地址"),
    ("DNS-RISK-06", "ns_name_hijack", "重要域服务器篡改NS记录"),
    ("DNS-RISK-07", "domain_answer_hijack", "重要域名权威应答内容被篡改"),
]

MIDTERM_NEGATIVE_CASES = [
    ("DNS-NORMAL-01", "正常解析", "正常解析不形成最终风险告警"),
    ("DNS-NORMAL-02", "普通 NXDOMAIN", "普通 NXDOMAIN 标记为可过滤事件"),
    ("DNS-NORMAL-03", "单节点瞬时超时", "单节点瞬时超时标记为已恢复或已过滤"),
    ("DNS-NORMAL-04", "合法 NS 变更", "合法 NS 变更结合可信库过滤"),
    ("DNS-NORMAL-05", "短时 SERVFAIL 后恢复", "短时 SERVFAIL 后恢复不进入最终告警"),
]

MIDTERM_METHOD_MODULES = OrderedDict(
    [
        ("availability_baseline_validation", "可用性探测"),
        ("root_tld_delegation_validation", "根区顶级域委派校验"),
        ("latency_distribution_analysis", "延迟分布分析"),
        ("answer_compare", "应答内容比对"),
        ("route_path_analysis", "路由路径分析"),
        ("resolution_path_analysis", "解析路径分析"),
        ("composite_judgement", "综合研判结果"),
        ("negative_filter", "无风险样例过滤"),
    ]
)

MIDTERM_REVIEW_STEP_DEFINITIONS = [
    {
        "stepNo": 1,
        "stepCode": "environment_check",
        "title": "确认靶场与前置条件",
        "testStep": "确认靶场、DNS 仿真环境、DNS 风险发现与仿真验证系统和数据库服务时间同步，记录风险注入开始时间。",
        "expectedResult": "各设备时间同步，风险注入时间可追溯。",
    },
    {
        "stepNo": 2,
        "stepCode": "risk_injection_review",
        "title": "执行风险注入与自动评审",
        "testStep": "对 7 类风险分别执行 30 次风险注入，共 210 次风险注入，并记录每次风险注入时间。",
        "expectedResult": "完成 210 次风险注入并开始自动评审，首末注入时间和处理进度可追踪。",
    },
    {
        "stepNo": 3,
        "stepCode": "risk_discovery_record",
        "title": "生成风险发现记录",
        "testStep": "等待系统输出风险告警或风险确认结果，在页面查看各风险场景对应的首次告警时间、首次复测时间、风险确认时间和关联证据编号。",
        "expectedResult": "系统输出各场景首告警/确认时间，能够关联到风险场景和证据编号。",
    },
    {
        "stepNo": 4,
        "stepCode": "timeliness_statistics",
        "title": "生成发现时效统计",
        "testStep": "在页面查看系统按风险场景自动计算的平均发现时间，并查看本次测试轮次的总体平均发现时间统计结果。",
        "expectedResult": "各类风险平均发现时间可计算，总体平均发现时间小于 120 秒。",
    },
    {
        "stepNo": 5,
        "stepCode": "final_conclusion",
        "title": "生成测试结论",
        "testStep": "在页面查看指标判定结果，核对总体平均发现时间是否小于 120 秒，并核查风险注入记录、风险发现记录和统计结果是否一致。",
        "expectedResult": "发现时间小于 2 分钟，统计结果与注入/发现记录一致。",
    },
]


def _midterm_positive_sample_distribution():
    base = MIDTERM_REVIEW_POSITIVE_SAMPLE_COUNT // len(MIDTERM_RISK_CASES)
    remainder = MIDTERM_REVIEW_POSITIVE_SAMPLE_COUNT % len(MIDTERM_RISK_CASES)
    return {
        risk_type: base + (1 if index < remainder else 0)
        for index, (_, risk_type, _) in enumerate(MIDTERM_RISK_CASES)
    }


def _demo_seed(seed=""):
    value = str(seed or "").strip()
    return value or uuid4().hex[:12]


def _demo_domain(index, risk_type="normal"):
    if risk_type == "tld_deleted":
        tld = "tlddel"
    elif risk_type == "tld_tampered":
        tld = "tldtamper"
    else:
        tld = "test"
    return "%s-%04d.%s" % (DEMO_DOMAIN_PREFIX, int(index), tld)


def _demo_role_fqdn(domain_name, role):
    if role == DEMO_ROLE_APEX:
        return domain_name
    if role == DEMO_ROLE_NS_HOST:
        return "ns1.%s" % domain_name
    return "www.%s" % domain_name


def _risk_role(risk_type):
    return DEMO_ROLE_BY_RISK.get(risk_type, DEMO_ROLE_WEB)


def _risk_label(risk_type):
    return DEMO_RISK_LABELS.get(risk_type, risk_type)


def _midterm_method_label(method_code):
    if method_code in MIDTERM_METHOD_MODULES:
        return MIDTERM_METHOD_MODULES[method_code]
    return get_method_label_by_code(method_code) or method_code


def _midterm_method_codes_for_risk(risk_type):
    mapping = {
        "unreach": ["availability_baseline_validation", "route_path_analysis", "composite_judgement"],
        "no_service": ["availability_baseline_validation", "composite_judgement"],
        "tld_deleted": ["root_tld_delegation_validation", "answer_compare", "composite_judgement"],
        "tld_tampered": ["root_tld_delegation_validation", "answer_compare", "composite_judgement"],
        "domain_answer_hijack": ["availability_baseline_validation", "answer_compare", "composite_judgement"],
        "refused": ["availability_baseline_validation", "answer_compare", "composite_judgement"],
        "empty_answer": ["availability_baseline_validation", "answer_compare", "composite_judgement"],
        "record_deletion": ["availability_baseline_validation", "answer_compare", "resolution_path_analysis", "composite_judgement"],
        "ns_ip_hijack": ["answer_compare", "resolution_path_analysis", "latency_distribution_analysis", "route_path_analysis", "composite_judgement"],
        "ns_name_hijack": ["answer_compare", "resolution_path_analysis", "latency_distribution_analysis", "route_path_analysis", "composite_judgement"],
        "normal": ["negative_filter"],
    }
    return mapping.get(risk_type, ["composite_judgement"])


def _normalize_passive_clues(value):
    if not isinstance(value, (list, tuple)):
        return []
    clues = []
    for item in value[:8]:
        if not isinstance(item, dict):
            continue
        clue = {
            "id": item.get("id"),
            "alertType": str(item.get("alertType") or item.get("alert_type") or "")[:80],
            "alertTypeLabel": str(item.get("alertTypeLabel") or item.get("alert_type_label") or "")[:120],
            "queryDomain": str(item.get("queryDomain") or item.get("query_domain") or "")[:255],
            "serverIp": str(item.get("serverIp") or item.get("server_ip") or "")[:80],
            "queryType": str(item.get("queryType") or item.get("query_type") or "")[:24],
            "rcode": str(item.get("rcode") or "")[:40],
            "eventTime": str(item.get("eventTime") or item.get("event_time") or "")[:80],
            "createTime": str(item.get("createTime") or item.get("create_time") or "")[:80],
            "comments": str(item.get("comments") or "")[:255],
            "rawContent": str(item.get("rawContent") or item.get("raw_content") or "")[:1000],
        }
        if clue["queryDomain"] or clue["serverIp"] or clue["alertType"]:
            if not clue["alertTypeLabel"]:
                clue["alertTypeLabel"] = clue["alertType"] or "被动告警"
            clues.append(clue)
    return clues


def _case_input_payload(run):
    meta = run.meta if run else {}
    case_input = meta.get("caseInput") if isinstance(meta, dict) else {}
    if not isinstance(case_input, dict):
        case_input = {}
    return {
        "caseId": case_input.get("caseId") or "",
        "passiveClues": _normalize_passive_clues(case_input.get("passiveClues") or []),
        "createdAt": case_input.get("createdAt") or "",
    }


def _save_case_input(run, case_id, passive_clues):
    if not run:
        return
    meta = run.meta if isinstance(run.meta, dict) else {}
    meta["caseInput"] = {
        "caseId": case_id,
        "passiveClues": _normalize_passive_clues(passive_clues),
        "createdAt": timezone.now().isoformat(),
    }
    run.meta_text = json_dumps(meta, {})
    run.save(update_fields=["meta_text", "update_time"])


def _passive_clue_summary(passive_clues):
    if not passive_clues:
        return ""
    first = passive_clues[0]
    target = first.get("queryDomain") or first.get("serverIp") or "未知目标"
    alert_type = first.get("alertTypeLabel") or first.get("alertType") or "被动告警"
    rcode = first.get("rcode") or "未知 RCODE"
    return "被动线索显示 %s 命中 %s，返回码 %s。" % (target, alert_type, rcode)


def _analysis_flow_payload(run, case_id, passive_clues, case1_summary, case2_summary):
    clue_summary = _passive_clue_summary(passive_clues)
    active_parts = []
    if case_id in {"case1", "both"}:
        active_parts.append(
            "案例1主动核实：多节点目标域名状态 %s，control %s，Auth %s。"
            % (
                case1_summary.get("targetStatus") or "--",
                case1_summary.get("controlStatus") or "--",
                case1_summary.get("authHealth") or "--",
            )
        )
    if case_id in {"case2", "both"}:
        active_parts.append(
            "案例2主动核实：baseline/observed 链路对比，一致性 %s/%s。"
            % (case2_summary.get("matched") or 0, case2_summary.get("total") or 0)
        )
    judgement_parts = []
    if clue_summary:
        judgement_parts.append(clue_summary)
    if case_id in {"case1", "both"}:
        judgement_parts.append(case1_summary.get("judgement") or "")
    if case_id in {"case2", "both"}:
        judgement_parts.append(case2_summary.get("judgement") or "")
    return {
        "passive": {
            "title": "被动提供线索",
            "status": "available" if passive_clues else "empty",
            "summary": clue_summary or "暂无可用被动线索，本次按靶场默认目标演示。",
            "count": len(passive_clues),
        },
        "activeVerification": {
            "title": "主动核实",
            "status": "completed" if run else "pending",
            "summary": " ".join([item for item in active_parts if item]) or "等待启动主动探测。",
        },
        "judgement": {
            "title": "综合研判",
            "status": "completed" if run else "pending",
            "summary": " ".join([item for item in judgement_parts if item]) or "等待被动线索与主动核实结果汇聚。",
        },
    }


def _build_demo_assignments(seed):
    randomizer = random.Random(str(seed))
    slot_indexes = list(range(1, DEMO_HOST_COUNT + 1))
    randomizer.shuffle(slot_indexes)

    target_risks = OrderedDict()
    cursor = 0
    for risk_type in DEMO_DYNAMIC_RISKS:
        target_risks[risk_type] = sorted(slot_indexes[cursor : cursor + DEMO_ABNORMAL_HOSTS_PER_RISK])
        cursor += DEMO_ABNORMAL_HOSTS_PER_RISK
    normal_indexes = sorted(slot_indexes[cursor:])

    assignments = []
    for index in range(1, DEMO_HOST_COUNT + 1):
        target_risk = "normal"
        for risk_type, indexes in target_risks.items():
            if index in indexes:
                target_risk = risk_type
                break
        role = _risk_role(target_risk)
        domain_name = _demo_domain(index, target_risk)
        assignments.append(
            {
                "index": index,
                "domain": domain_name,
                "targetRisk": target_risk,
                "currentRisk": "normal",
                "role": role,
                "fqdn": _demo_role_fqdn(domain_name, role),
            }
        )
    assignments.sort(key=lambda item: int(item["index"]))
    return assignments, normal_indexes


def _build_event_offsets(seed):
    randomizer = random.Random("%s:timeline" % seed)
    candidates = list(range(DEMO_RISK_WINDOW_START_SECONDS, DEMO_RISK_WINDOW_END_SECONDS + 1, 10))
    randomizer.shuffle(candidates)
    selected = sorted(candidates[: len(DEMO_DYNAMIC_RISKS)])
    return selected


def _demo_defaults():
    return {
        "owner": DEMO_DOMAIN_OWNER,
        "importance": DnsTrustDomain.IMPORTANCE_MEDIUM,
        "enabled": True,
        "notes": "DNS Threat Lab 动态演示域",
    }


def _upsert_demo_trust_objects(assignments):
    domain_names = [normalize_name(item["domain"]) for item in assignments]
    domain_defaults = _demo_defaults()
    existing_domains = {
        item.domain: item
        for item in DnsTrustDomain.objects.filter(environment=DnsTrustDomain.ENV_LAB, domain__in=domain_names)
    }
    missing_domains = [
        DnsTrustDomain(domain=domain, environment=DnsTrustDomain.ENV_LAB, **domain_defaults)
        for domain in domain_names
        if domain not in existing_domains
    ]
    if missing_domains:
        DnsTrustDomain.objects.bulk_create(missing_domains, batch_size=200, ignore_conflicts=True)

    domains = {
        item.domain: item
        for item in DnsTrustDomain.objects.filter(environment=DnsTrustDomain.ENV_LAB, domain__in=domain_names)
    }
    domains_to_update = []
    for domain in domains.values():
        changed = False
        for field, value in domain_defaults.items():
            if getattr(domain, field) != value:
                setattr(domain, field, value)
                changed = True
        if changed:
            domains_to_update.append(domain)
    if domains_to_update:
        DnsTrustDomain.objects.bulk_update(domains_to_update, ["owner", "importance", "enabled", "notes", "update_time"], batch_size=200)

    desired_hosts = []
    for domain_name in domain_names:
        domain = domains[domain_name]
        desired_hosts.extend(
            [
                (domain, normalize_name(domain.domain), DEMO_ROLE_APEX, "role=apex demo"),
                (domain, normalize_name("ns1.%s" % domain.domain), DEMO_ROLE_NS_HOST, "role=ns_host demo"),
                (domain, normalize_name("www.%s" % domain.domain), DEMO_ROLE_WEB, "role=web demo"),
            ]
        )

    domain_ids = [item.id for item in domains.values()]
    existing_hosts = {
        (item.domain_id, item.fqdn): item
        for item in DnsTrustHost.objects.filter(domain_id__in=domain_ids)
    }
    missing_hosts = [
        DnsTrustHost(
            domain=domain,
            fqdn=fqdn,
            baseline_source=DnsTrustHost.SOURCE_LAB_SEED,
            baseline_status=DnsTrustHost.STATUS_TRUSTED,
            enabled=True,
            notes=notes,
        )
        for domain, fqdn, _role, notes in desired_hosts
        if (domain.id, fqdn) not in existing_hosts
    ]
    if missing_hosts:
        DnsTrustHost.objects.bulk_create(missing_hosts, batch_size=500, ignore_conflicts=True)

    host_fqdns = [fqdn for _domain, fqdn, _role, _notes in desired_hosts]
    hosts = {
        (item.domain_id, item.fqdn): item
        for item in DnsTrustHost.objects.filter(domain_id__in=domain_ids, fqdn__in=host_fqdns)
    }
    host_updates = []
    role_hosts_by_domain = {}
    for domain, fqdn, role, notes in desired_hosts:
        host = hosts[(domain.id, fqdn)]
        role_hosts_by_domain.setdefault(domain.domain, {})[role] = host
        host.baseline_source = DnsTrustHost.SOURCE_LAB_SEED
        host.baseline_status = DnsTrustHost.STATUS_TRUSTED
        host.allow_wildcard = False
        host.allow_axfr = False
        host.allow_rebind = False
        host.dnssec_expected = False
        host.enabled = True
        host.notes = notes
        host_updates.append(host)
    if host_updates:
        DnsTrustHost.objects.bulk_update(
            host_updates,
            [
                "baseline_source",
                "baseline_status",
                "allow_wildcard",
                "allow_axfr",
                "allow_rebind",
                "dnssec_expected",
                "enabled",
                "notes",
                "update_time",
            ],
            batch_size=500,
        )

    host_ids = [host.id for host in hosts.values()]
    if host_ids:
        baseline_qs = DnsTrustRecordBaseline.objects.filter(host_id__in=host_ids)
        baseline_qs._raw_delete(baseline_qs.db)
    baselines = []
    for domain_name in domain_names:
        domain_hosts = role_hosts_by_domain[domain_name]
        apex_host = domain_hosts[DEMO_ROLE_APEX]
        ns_host = domain_hosts[DEMO_ROLE_NS_HOST]
        web_host = domain_hosts[DEMO_ROLE_WEB]
        baselines.extend(
            [
                DnsTrustRecordBaseline(
                    host=apex_host,
                    section=DnsTrustRecordBaseline.SECTION_ANSWER,
                    rrname=normalize_name(domain_name),
                    rrtype="A",
                    rrvalue=STATIC_IPS["normal_ip"],
                    ttl_min=300,
                    ttl_max=300,
                ),
                DnsTrustRecordBaseline(
                    host=apex_host,
                    section=DnsTrustRecordBaseline.SECTION_AUTHORITY,
                    rrname=normalize_name(domain_name),
                    rrtype="NS",
                    rrvalue=normalize_name(ns_host.fqdn),
                    ttl_min=300,
                    ttl_max=300,
                ),
                DnsTrustRecordBaseline(
                    host=ns_host,
                    section=DnsTrustRecordBaseline.SECTION_ANSWER,
                    rrname=normalize_name(ns_host.fqdn),
                    rrtype="A",
                    rrvalue=STATIC_IPS["normal_ip"],
                    ttl_min=300,
                    ttl_max=300,
                ),
                DnsTrustRecordBaseline(
                    host=web_host,
                    section=DnsTrustRecordBaseline.SECTION_ANSWER,
                    rrname=normalize_name(web_host.fqdn),
                    rrtype="A",
                    rrvalue=STATIC_IPS["normal_ip"],
                    ttl_min=300,
                    ttl_max=300,
                ),
            ]
        )
    DnsTrustRecordBaseline.objects.bulk_create(baselines, batch_size=1000)

    # 确保靶场 lab 环境存在 TLD 根区基线，覆盖演示域名用到的 TLD
    lab_tlds = {"test", "tlddel", "tldtamper"}
    for domain_name in domain_names:
        labels = normalize_name(domain_name).split(".")
        if labels and labels[-1]:
            lab_tlds.add(labels[-1])
    now = timezone.now()
    egress_version = get_dnsrisk_egress_version()
    for tld_name in sorted(lab_tlds):
        DnsTrustTldBaseline.objects.update_or_create(
            environment=DnsTrustDomain.ENV_LAB,
            tld=tld_name,
            defaults={
                "ns_names_text": json_dumps(["ns1.%s" % tld_name], []),
                "glue_ips_text": json_dumps([STATIC_IPS["lab_tld"]], []),
                "egress_version": egress_version,
                "captured_at": now,
                "enabled": True,
                "notes": "由 DNS Threat Lab 运维演示导入",
            },
        )

    selected_host_ids = []
    for item in assignments:
        domain_hosts = role_hosts_by_domain[normalize_name(item["domain"])]
        selected_host = domain_hosts[item["role"]]
        item["selectedHostId"] = selected_host.id
        item["apexHostId"] = domain_hosts[DEMO_ROLE_APEX].id
        item["nsHostId"] = domain_hosts[DEMO_ROLE_NS_HOST].id
        item["webHostId"] = domain_hosts[DEMO_ROLE_WEB].id
        item["fqdn"] = selected_host.fqdn
        selected_host_ids.append(selected_host.id)
    return assignments, selected_host_ids


def _active_demo_queryset():
    return DnsLabDemoRun.objects.filter(status__in=DEMO_RUN_ACTIVE_STATUSES).order_by("-id")


def get_active_demo_run():
    return _active_demo_queryset().select_related("monitor_profile").first()


def get_demo_run(run_id):
    run = DnsLabDemoRun.objects.select_related("monitor_profile").filter(pk=run_id).first()
    if not run:
        raise ValueError("演示会话不存在")
    return run


def _load_demo_run_jobs(run):
    profile_id = run.monitor_profile_id
    if not profile_id or not run.started_at:
        return []
    queryset = DnsBatchScanJob.objects.filter(
        environment=DnsTrustDomain.ENV_LAB,
        create_time__gte=run.started_at - timedelta(minutes=1),
    )
    queryset = queryset.filter(
        Q(filters_text__contains='"monitorProfileId": %s' % int(profile_id))
        | Q(filters_text__contains='"monitorProfileId":%s' % int(profile_id))
    )
    jobs = list(queryset.order_by("id"))
    filtered = []
    for job in jobs:
        filters = job.filters
        if int(filters.get("monitorProfileId") or 0) != int(profile_id):
            continue
        filtered.append(job)
    return filtered


def _result_detected_at(row, risk_type):
    for item in row.evidence.get("verdicts") or []:
        if item.get("riskType") != risk_type:
            continue
        if item.get("status") not in (None, "", "suspicious"):
            continue
        detected_at = parse_datetime(str(item.get("detectedAt") or ""))
        if detected_at:
            return detected_at
    return row.create_time


def _result_snapshot_id(row):
    return row.snapshot_id or row.evidence.get("snapshotId")


def _latest_job_summary(jobs):
    latest = jobs[-1] if jobs else None
    if not latest:
        return None
    return {
        "id": latest.id,
        "status": latest.status,
        "processedHosts": int(latest.processed_hosts or 0),
        "successHosts": int(latest.success_hosts or 0),
        "suspiciousHosts": int(latest.suspicious_hosts or 0),
        "errorHosts": int(latest.error_hosts or 0),
        "startedAt": latest.started_at.isoformat() if latest.started_at else None,
        "finishedAt": latest.finished_at.isoformat() if latest.finished_at else None,
        "summary": latest.summary_message,
    }


def _is_constructed_detection(row, risk_type, event):
    if not row or not event or not event.fired_at:
        return False
    if row.status != DnsBatchScanResult.STATUS_SUSPICIOUS or risk_type not in (row.risk_types or []):
        return False
    detected_at = _result_detected_at(row, risk_type)
    return bool(detected_at and detected_at >= event.fired_at)


def _assignment_status_for_risk(assignment, first_detection, event, is_overdue=False):
    if first_detection:
        return "detected"
    if is_overdue:
        return "overdue"
    if event and event.fired_at:
        return "waiting_detection"
    return "not_triggered"


def _build_risk_timeline(run, assignments, events, jobs):
    now = timezone.now()
    host_ids = [int(item.get("selectedHostId") or 0) for item in assignments if item.get("selectedHostId")]
    results = list(
        DnsBatchScanResult.objects.filter(job_id__in=[job.id for job in jobs], host_id__in=host_ids)
        .only(
            "id",
            "job_id",
            "host_id",
            "snapshot_id",
            "create_time",
            "status",
            "summary_message",
            "rcode",
            "error_kind",
            "latency_ms",
            "risk_types_text",
            "evidence_text",
        )
        .order_by("create_time", "id")
    ) if jobs and host_ids else []
    latest_results_by_host = OrderedDict()
    for row in results:
        latest_results_by_host[row.host_id] = row

    risk_timeline = []
    for event in events:
        target_assignments = [item for item in assignments if item.get("targetRisk") == event.risk_type]
        target_host_ids = {int(item.get("selectedHostId") or 0) for item in target_assignments if item.get("selectedHostId")}
        suspicious_rows = [
            row for row in results
            if row.host_id in target_host_ids and _is_constructed_detection(row, event.risk_type, event)
        ]
        first_row = suspicious_rows[0] if suspicious_rows else None
        first_detected_at = _result_detected_at(first_row, event.risk_type) if first_row else None
        is_overdue = bool(
            event.fired_at
            and not first_detected_at
            and run.monitor_profile_id
            and now >= event.fired_at + timedelta(seconds=DEMO_DETECTION_OVERDUE_SECONDS)
        )
        status_value = "detected" if first_row else ("overdue" if is_overdue else ("fired" if event.fired_at else "planned"))
        host_details = []
        for assignment in target_assignments:
            host_id = int(assignment.get("selectedHostId") or 0)
            host_rows = [row for row in suspicious_rows if row.host_id == host_id]
            first_host_row = host_rows[0] if host_rows else None
            latest_row = latest_results_by_host.get(host_id)
            host_details.append(
                {
                    "fqdn": assignment["fqdn"],
                    "role": assignment["role"],
                    "status": _assignment_status_for_risk(assignment, first_host_row, event, is_overdue=is_overdue),
                    "constructedAt": event.fired_at.isoformat() if event.fired_at else None,
                    "firstDetectedAt": _result_detected_at(first_host_row, event.risk_type).isoformat() if first_host_row else None,
                    "snapshotId": _result_snapshot_id(first_host_row) if first_host_row else None,
                    "firstDetectedJobId": first_host_row.job_id if first_host_row else None,
                    "rcode": first_host_row.rcode if first_host_row else (latest_row.rcode if latest_row else ""),
                    "summary": first_host_row.summary_message if first_host_row else (latest_row.summary_message if latest_row else ""),
                }
            )
        lag_seconds = None
        if event.fired_at and first_detected_at:
            lag_seconds = max(0, int((first_detected_at - event.fired_at).total_seconds()))
        risk_timeline.append(
            {
                "riskType": event.risk_type,
                "label": _risk_label(event.risk_type),
                "plannedAt": event.planned_at.isoformat() if event.planned_at else None,
                "constructedAt": event.fired_at.isoformat() if event.fired_at else None,
                "firstDetectedAt": first_detected_at.isoformat() if first_detected_at else None,
                "detectionLagSeconds": lag_seconds,
                "firstDetectedHost": next(
                    (
                        item["fqdn"]
                        for item in target_assignments
                        if int(item.get("selectedHostId") or 0) == (first_row.host_id if first_row else 0)
                    ),
                    "",
                ),
                "firstDetectedJobId": first_row.job_id if first_row else None,
                "firstDetectedSnapshotId": _result_snapshot_id(first_row) if first_row else None,
                "status": status_value,
                "hostDetails": host_details,
                "hostCount": len(target_assignments),
            }
        )
    return risk_timeline


def build_demo_run_payload(run):
    if not isinstance(run, DnsLabDemoRun):
        run = get_demo_run(run)
    assignments = list(run.assignments or [])
    events = list(run.events.order_by("sequence_no", "id"))
    jobs = _load_demo_run_jobs(run)
    latest_job = _latest_job_summary(jobs)
    risk_timeline = _build_risk_timeline(run, assignments, events, jobs)
    assignment_counter = OrderedDict()
    for risk_type in ["normal"] + DEMO_DYNAMIC_RISKS:
        assignment_counter[risk_type] = len([item for item in assignments if item.get("targetRisk") == risk_type])
    return {
        "id": run.id,
        "status": run.status,
        "seed": run.seed,
        "hostCount": int(run.host_count or 0),
        "normalHostCount": int(run.normal_host_count or 0),
        "abnormalHostsPerRisk": int(run.abnormal_hosts_per_risk or 0),
        "startedAt": run.started_at.isoformat() if run.started_at else None,
        "finishedAt": run.finished_at.isoformat() if run.finished_at else None,
        "windowStartAt": run.window_start_at.isoformat() if run.window_start_at else None,
        "windowEndAt": run.window_end_at.isoformat() if run.window_end_at else None,
        "summaryMessage": run.summary_message,
        "lastError": run.last_error,
        "monitorProfileId": run.monitor_profile_id,
        "assignmentSummary": [
            {"riskType": risk_type, "label": _risk_label(risk_type), "count": count}
            for risk_type, count in assignment_counter.items()
        ],
        "riskTimeline": risk_timeline,
        "eventTimeline": [
            {
                "id": item.id,
                "sequenceNo": item.sequence_no,
                "riskType": item.risk_type,
                "label": _risk_label(item.risk_type),
                "plannedAt": item.planned_at.isoformat() if item.planned_at else None,
                "firedAt": item.fired_at.isoformat() if item.fired_at else None,
                "status": item.status,
                "summaryMessage": item.summary_message,
                "hostFqdns": item.host_fqdns,
            }
            for item in events
        ],
        "latestJob": latest_job,
    }


def _demo_run_summary(run):
    if not run:
        return None
    return {
        "id": run.id,
        "status": run.status,
        "seed": run.seed,
        "hostCount": int(run.host_count or 0),
        "normalHostCount": int(run.normal_host_count or 0),
        "abnormalHostsPerRisk": int(run.abnormal_hosts_per_risk or 0),
        "startedAt": run.started_at.isoformat() if run.started_at else None,
        "finishedAt": run.finished_at.isoformat() if run.finished_at else None,
        "windowStartAt": run.window_start_at.isoformat() if run.window_start_at else None,
        "windowEndAt": run.window_end_at.isoformat() if run.window_end_at else None,
        "summaryMessage": run.summary_message,
        "lastError": run.last_error,
        "monitorProfileId": run.monitor_profile_id,
    }


def _empty_construct_payload():
    return {
        "activeRun": None,
        "timeline": [],
        "constructedCount": 0,
        "pendingCount": 0,
        "detectedCount": 0,
        "overdueCount": 0,
        "latestError": "",
    }


def _empty_detection_payload():
    return {
        "activeRun": None,
        "detectionStarted": False,
        "latestJob": None,
        "timeline": [],
        "detectedCount": 0,
        "pendingCount": 0,
        "overdueCount": 0,
        "latestError": "",
        "monitorResult": None,
    }


def _demo_scan_window_start(run):
    if not run or not run.started_at:
        return None
    return run.started_at - timedelta(minutes=1)


def _latest_demo_job_fast(run):
    window_start = _demo_scan_window_start(run)
    if not window_start:
        return None
    queryset = DnsBatchScanJob.objects.filter(
        environment=DnsTrustDomain.ENV_LAB,
        create_time__gte=window_start,
    )
    if run.monitor_profile_id:
        queryset = queryset.filter(
            Q(filters_text__contains='"monitorProfileId": %s' % int(run.monitor_profile_id))
            | Q(filters_text__contains='"monitorProfileId":%s' % int(run.monitor_profile_id))
        )
    latest = queryset.order_by("-id").first()
    if not latest:
        return None
    return {
        "id": latest.id,
        "status": latest.status,
        "processedHosts": int(latest.processed_hosts or 0),
        "successHosts": int(latest.success_hosts or 0),
        "suspiciousHosts": int(latest.suspicious_hosts or 0),
        "errorHosts": int(latest.error_hosts or 0),
        "startedAt": latest.started_at.isoformat() if latest.started_at else None,
        "finishedAt": latest.finished_at.isoformat() if latest.finished_at else None,
        "summary": latest.summary_message,
    }


def _load_demo_results_fast(run, host_ids):
    if not run or not host_ids:
        return []
    window_start = _demo_scan_window_start(run)
    queryset = (
        DnsBatchScanResult.objects.filter(host_id__in=host_ids)
        .only(
            "id",
            "job_id",
            "host_id",
            "snapshot_id",
            "create_time",
            "status",
            "summary_message",
            "rcode",
            "error_kind",
            "latency_ms",
            "risk_types_text",
            "evidence_text",
        )
    )
    if window_start:
        queryset = queryset.filter(create_time__gte=window_start)
    return list(queryset.order_by("create_time", "id"))


def _load_demo_suspicious_results_fast(run, host_ids):
    if not run or not host_ids:
        return []
    window_start = _demo_scan_window_start(run)
    queryset = DnsBatchScanResult.objects.filter(
        host_id__in=host_ids,
        status=DnsBatchScanResult.STATUS_SUSPICIOUS,
    ).values("host_id", "job_id", "snapshot_id", "create_time", "risk_types_text")
    if window_start:
        queryset = queryset.filter(create_time__gte=window_start)
    return list(queryset.order_by("create_time", "id"))


def _result_row_risk_types(row):
    return DnsBatchScanResult.loads(row.get("risk_types_text"), [])


def _build_active_detection_timeline(run):
    assignments = list(run.assignments or [])
    events = list(run.events.order_by("sequence_no", "id"))
    risk_assignments_by_type = OrderedDict(
        (
            risk_type,
            [item for item in assignments if item.get("targetRisk") == risk_type],
        )
        for risk_type in DEMO_DYNAMIC_RISKS
    )
    if not run.monitor_profile_id:
        return [
            {
                "riskType": event.risk_type,
                "label": _risk_label(event.risk_type),
                "plannedAt": event.planned_at.isoformat() if event.planned_at else None,
                "constructedAt": event.fired_at.isoformat() if event.fired_at else None,
                "firstDetectedAt": None,
                "detectionLagSeconds": None,
                "firstDetectedHost": "",
                "firstDetectedJobId": None,
                "firstDetectedSnapshotId": None,
                "status": "fired" if event.fired_at else "planned",
                "hostCount": len(risk_assignments_by_type.get(event.risk_type) or []),
            }
            for event in events
        ]
    host_ids = [
        int(item.get("selectedHostId") or 0)
        for target_assignments in risk_assignments_by_type.values()
        for item in target_assignments
        if item.get("selectedHostId")
    ]
    results = _load_demo_suspicious_results_fast(run, host_ids)

    now = timezone.now()
    timeline = []
    for event in events:
        target_assignments = risk_assignments_by_type.get(event.risk_type) or []
        target_host_ids = {int(item.get("selectedHostId") or 0) for item in target_assignments if item.get("selectedHostId")}
        suspicious_rows = [
            row for row in results
            if row["host_id"] in target_host_ids
            and event.fired_at
            and event.risk_type in _result_row_risk_types(row)
            and row["create_time"] >= event.fired_at
        ]
        first_row = suspicious_rows[0] if suspicious_rows else None
        first_detected_at = first_row["create_time"] if first_row else None
        is_overdue = bool(
            event.fired_at
            and not first_detected_at
            and run.monitor_profile_id
            and now >= event.fired_at + timedelta(seconds=DEMO_DETECTION_OVERDUE_SECONDS)
        )
        lag_seconds = None
        if event.fired_at and first_detected_at:
            lag_seconds = max(0, int((first_detected_at - event.fired_at).total_seconds()))
        first_detected_host = ""
        if first_row:
            for assignment in target_assignments:
                if int(assignment.get("selectedHostId") or 0) == first_row["host_id"]:
                    first_detected_host = assignment["fqdn"]
                    break
        timeline.append(
            {
                "riskType": event.risk_type,
                "label": _risk_label(event.risk_type),
                "plannedAt": event.planned_at.isoformat() if event.planned_at else None,
                "constructedAt": event.fired_at.isoformat() if event.fired_at else None,
                "firstDetectedAt": first_detected_at.isoformat() if first_detected_at else None,
                "detectionLagSeconds": lag_seconds,
                "firstDetectedHost": first_detected_host,
                "firstDetectedJobId": first_row["job_id"] if first_row else None,
                "firstDetectedSnapshotId": first_row["snapshot_id"] if first_row else None,
                "status": "detected" if first_row else ("overdue" if is_overdue else ("fired" if event.fired_at else "planned")),
                "hostCount": len(target_assignments),
            }
        )
    return timeline


def get_active_demo_construct_payload():
    run = get_active_demo_run()
    if not run:
        return _empty_construct_payload()
    return build_demo_construct_payload(run)


def get_active_demo_detection_payload():
    run = get_active_demo_run()
    if not run:
        return _empty_detection_payload()
    return build_demo_detection_payload(run)


def build_demo_construct_payload(run):
    if not isinstance(run, DnsLabDemoRun):
        run = get_demo_run(run)
    risk_timeline = _build_active_detection_timeline(run)
    risk_status = {item["riskType"]: item["status"] for item in risk_timeline}
    timeline = []
    for item in run.events.order_by("sequence_no", "id"):
        status = risk_status.get(item.risk_type) or item.status
        timeline.append(
            {
                "id": item.id,
                "sequenceNo": item.sequence_no,
                "riskType": item.risk_type,
                "label": _risk_label(item.risk_type),
                "plannedAt": item.planned_at.isoformat() if item.planned_at else None,
                "constructedAt": item.fired_at.isoformat() if item.fired_at else None,
                "status": status,
                "hostFqdns": item.host_fqdns,
            }
        )
    constructed_count = len([item for item in timeline if item["constructedAt"]])
    detected_count = len([item for item in timeline if item["status"] == "detected"])
    overdue_count = len([item for item in timeline if item["status"] == "overdue"])
    return {
        "activeRun": _demo_run_summary(run),
        "timeline": timeline,
        "constructedCount": constructed_count,
        "pendingCount": max(len(timeline) - constructed_count, 0),
        "detectedCount": detected_count,
        "overdueCount": overdue_count,
        "latestError": run.last_error,
    }


def build_demo_detection_payload(run, monitor_result=None):
    if not isinstance(run, DnsLabDemoRun):
        run = get_demo_run(run)
    timeline = [
        {
            "riskType": item["riskType"],
            "label": item["label"],
            "constructedAt": item["constructedAt"],
            "firstDetectedAt": item["firstDetectedAt"],
            "detectionLagSeconds": item["detectionLagSeconds"],
            "firstDetectedHost": item["firstDetectedHost"],
            "firstDetectedJobId": item["firstDetectedJobId"],
            "firstDetectedSnapshotId": item["firstDetectedSnapshotId"],
            "status": item["status"],
            "hostCount": item["hostCount"],
        }
        for item in _build_active_detection_timeline(run)
    ]
    detected_count = len([item for item in timeline if item["status"] == "detected"])
    overdue_count = len([item for item in timeline if item["status"] == "overdue"])
    return {
        "activeRun": _demo_run_summary(run),
        "detectionStarted": bool(run.monitor_profile_id),
        "latestJob": _latest_demo_job_fast(run),
        "timeline": timeline,
        "detectedCount": detected_count,
        "pendingCount": max(len(timeline) - detected_count - overdue_count, 0),
        "overdueCount": overdue_count,
        "latestError": run.last_error,
        "monitorResult": monitor_result,
    }


def _demo_selected_host_ids(run):
    assignments = list(run.assignments or []) if run else []
    if assignments:
        risk_ids = []
        for risk_type in DEMO_DYNAMIC_RISKS:
            risk_ids.extend(
                int(item.get("selectedHostId") or 0)
                for item in assignments
                if item.get("targetRisk") == risk_type and item.get("selectedHostId")
            )
        normal_ids = [
            int(item.get("selectedHostId") or 0)
            for item in assignments
            if item.get("targetRisk") not in DEMO_DYNAMIC_RISKS and item.get("selectedHostId")
        ]
        return [item for item in risk_ids + normal_ids if item]
    selected = run.meta.get("selectedHostIds") if run else []
    if selected:
        return [int(item) for item in selected if int(item or 0)]
    return []


def _demo_profile_due(profile, now):
    if not profile or not profile.enabled:
        return False
    if profile.last_job_id and getattr(profile.last_job, "status", "") in {DnsBatchScanJob.STATUS_PENDING, DnsBatchScanJob.STATUS_RUNNING}:
        last_started_at = profile.last_job.started_at or profile.last_job.create_time or profile.last_run_at
        stale_after_seconds = max(45, int(profile.interval_seconds or 60) * 2)
        if last_started_at and (now - last_started_at).total_seconds() < stale_after_seconds:
            return False
    if not profile.last_run_at:
        return True
    return (now - profile.last_run_at).total_seconds() >= int(profile.interval_seconds or 60)


def _schedule_demo_detection_job(profile):
    now = timezone.now()
    if not _demo_profile_due(profile, now):
        return None
    scheduled_job = create_scan_job(
        environment=profile.environment,
        host_ids=profile.host_ids,
        resolver=profile.resolver_ip,
        resolver_pool=profile.resolver_pool,
        timeout=profile.timeout_seconds,
        concurrency=profile.concurrency,
        keyword=profile.keyword,
        limit=profile.limit,
        requested_by=None,
        auto_start=False,
        extra_filters={"monitorProfileId": profile.id},
    )
    transaction.on_commit(lambda: _enqueue_scan_job_start(scheduled_job.id))
    profile.last_run_at = now
    profile.last_job = scheduled_job
    profile.summary_message = "最近调度任务 #%s，目标发现时延 %ss" % (scheduled_job.id, profile.target_detection_seconds)
    profile.save(update_fields=["last_run_at", "last_job", "summary_message", "update_time"])
    return scheduled_job


def _enqueue_scan_job_start(job_id):
    try:
        from dnsrisk.tasks import start_scan_job_task

        start_scan_job_task.delay(int(job_id))
    except Exception:
        from dnsrisk.services import start_scan_job

        start_scan_job(int(job_id))


def _demo_monitor_result(profile, scheduled_job):
    if not scheduled_job:
        return {"triggeredCount": 0, "skippedCount": 1, "failedCount": 0, "triggered": [], "failed": []}
    return {
        "triggeredCount": 1,
        "skippedCount": 0,
        "failedCount": 0,
        "triggered": [{"profileId": profile.id, "jobId": scheduled_job.id}],
        "failed": [],
    }


def start_demo_detection(run_id):
    scheduled_job = None
    with transaction.atomic():
        run = DnsLabDemoRun.objects.select_for_update().filter(pk=run_id).first()
        if not run:
            raise ValueError("演示会话不存在")
        if run.status not in {DnsLabDemoRun.STATUS_RUNNING, DnsLabDemoRun.STATUS_COMPLETED}:
            return build_demo_detection_payload(run)

        selected_host_ids = _demo_selected_host_ids(run)
        if not selected_host_ids:
            raise ValueError("演示会话缺少检测目标主机")

        profile_name = "靶场风险检测 #%s" % run.id
        profile = DnsOwnershipMonitorProfile.objects.filter(pk=run.monitor_profile_id).first() if run.monitor_profile_id else None
        if not profile:
            profile = DnsOwnershipMonitorProfile.objects.filter(
                environment=DnsTrustDomain.ENV_LAB,
                name=profile_name,
            ).order_by("-id").first()
        if profile:
            profile.enabled = True
            profile.interval_seconds = DEMO_MONITOR_INTERVAL_SECONDS
            profile.target_detection_seconds = DEMO_TARGET_DETECTION_SECONDS
            profile.resolver_ip = DEMO_RESOLVER_IP
            profile.concurrency = DEMO_MONITOR_CONCURRENCY
            profile.host_ids_text = json_dumps(selected_host_ids, [])
            profile.limit = DEMO_HOST_COUNT
            profile.summary_message = "演示检测已启动，等待首次调度"
            profile.save(
                update_fields=[
                    "enabled",
                    "interval_seconds",
                    "target_detection_seconds",
                    "resolver_ip",
                    "concurrency",
                    "host_ids_text",
                    "limit",
                    "summary_message",
                    "update_time",
                ]
            )
        else:
            profile = create_monitor_profile(
                name=profile_name,
                environment=DnsTrustDomain.ENV_LAB,
                resolver=DEMO_RESOLVER_IP,
                resolver_pool=[],
                interval_seconds=DEMO_MONITOR_INTERVAL_SECONDS,
                timeout=3,
                concurrency=DEMO_MONITOR_CONCURRENCY,
                keyword="",
                limit=DEMO_HOST_COUNT,
                host_ids=selected_host_ids,
                enabled=True,
                target_detection_seconds=DEMO_TARGET_DETECTION_SECONDS,
            )
            run.monitor_profile = profile
        run.summary_message = "检测已启动：正在持续扫描 %s 个演示主机" % DEMO_HOST_COUNT
        run.last_error = ""
        run.save(update_fields=["monitor_profile", "summary_message", "last_error", "update_time"])

        scheduled_job = _schedule_demo_detection_job(profile)

    monitor_result = _demo_monitor_result(profile, scheduled_job)
    return build_demo_detection_payload(get_demo_run(run_id), monitor_result=monitor_result)


def _record_payload(row):
    return {
        "section": row.section,
        "queryName": row.query_name,
        "queryType": row.query_type,
        "rrname": row.rrname,
        "rrtype": row.rrtype,
        "rrvalue": row.rrvalue,
        "ttl": row.ttl,
        "rawLine": row.raw_line,
    }


def _records_by_section(snapshot_id):
    groups = {"answerRecords": [], "authorityRecords": [], "additionalRecords": []}
    if not snapshot_id:
        return groups
    rows = DnsObservationRecord.objects.filter(snapshot_id=snapshot_id).order_by("section", "step_index", "repeat_index", "id")
    for row in rows:
        key = {
            DnsObservationRecord.SECTION_ANSWER: "answerRecords",
            DnsObservationRecord.SECTION_AUTHORITY: "authorityRecords",
            DnsObservationRecord.SECTION_ADDITIONAL: "additionalRecords",
        }.get(row.section)
        if key:
            groups[key].append(_record_payload(row))
    return groups


def _matching_verdict(row, risk_type):
    if not row:
        return {}
    for item in row.evidence.get("verdicts") or []:
        if item.get("riskType") != risk_type:
            continue
        if item.get("status") not in (None, "", "suspicious"):
            continue
        return item
    return {}


def _confidence_label(row):
    if not row:
        return ""
    evidence = row.evidence
    labels = evidence.get("confidenceLabels") or []
    return evidence.get("confidenceLabel") or (labels[0] if labels else "")


def build_demo_detection_detail_payload(run_id, risk_type):
    run = get_demo_run(run_id)
    if risk_type not in DEMO_DYNAMIC_RISKS:
        raise ValueError("风险类型不存在")
    assignments = [item for item in (run.assignments or []) if item.get("targetRisk") == risk_type]
    host_ids = [int(item.get("selectedHostId") or 0) for item in assignments if item.get("selectedHostId")]
    results = _load_demo_results_fast(run, host_ids)
    latest_results_by_host = OrderedDict()
    for row in results:
        latest_results_by_host[row.host_id] = row

    event = run.events.filter(risk_type=risk_type).first()
    host_details = []
    for assignment in assignments:
        host_id = int(assignment.get("selectedHostId") or 0)
        suspicious_rows = [
            row for row in results
            if row.host_id == host_id and _is_constructed_detection(row, risk_type, event)
        ]
        first_row = suspicious_rows[0] if suspicious_rows else None
        latest_row = latest_results_by_host.get(host_id)
        display_row = first_row or latest_row
        snapshot_id = _result_snapshot_id(display_row) if display_row else None
        records = _records_by_section(snapshot_id)
        verdict = _matching_verdict(first_row, risk_type)
        host_details.append(
            {
                "fqdn": assignment["fqdn"],
                "role": assignment["role"],
                "constructedAt": event.fired_at.isoformat() if event and event.fired_at else None,
                "firstDetectedAt": _result_detected_at(first_row, risk_type).isoformat() if first_row else None,
                "firstDetectedJobId": first_row.job_id if first_row else None,
                "snapshotId": snapshot_id,
                "rcode": display_row.rcode if display_row else "",
                "errorKind": display_row.error_kind if display_row else "",
                "latencyMs": display_row.latency_ms if display_row else None,
                "summaryMessage": display_row.summary_message if display_row else "",
                "riskTypes": display_row.risk_types if display_row else [],
                "confidenceLabel": _confidence_label(display_row),
                "methodCode": verdict.get("methodCode") or "",
                "methodLabel": verdict.get("methodLabel") or "",
                "verdictEvidence": verdict.get("evidence") or (first_row.evidence if first_row else {}),
                **records,
            }
        )

    return {
        "run": _demo_run_summary(run),
        "riskType": risk_type,
        "label": _risk_label(risk_type),
        "hostDetails": host_details,
    }


def _timeline_statuses(run):
    return {
        item["riskType"]: item["status"]
        for item in _build_active_detection_timeline(run)
    }


def _is_case_abnormal(status_value):
    return status_value in {"fired", "detected", "overdue"}


def _flatten_case_records(host_details):
    records = []
    for detail in host_details:
        for key in ("answerRecords", "authorityRecords", "additionalRecords"):
            records.extend(detail.get(key) or [])
    return records


def _listify(value):
    if not value:
        return []
    if isinstance(value, (list, tuple, set)):
        return [item for item in value if item]
    return [value]


def _first_value(values):
    for value in values:
        text = str(value or "").strip()
        if text:
            return text
    return ""


def _case_detail_payloads(run, risk_types):
    details = {}
    for risk_type in risk_types:
        try:
            details[risk_type] = build_demo_detection_detail_payload(run.id, risk_type)
        except ValueError:
            details[risk_type] = {"riskType": risk_type, "label": _risk_label(risk_type), "hostDetails": []}
    return details


def _case1_summary(run, statuses, details_by_risk):
    case_risks = ["unreach", "no_service", "tld_deleted", "tld_tampered"]
    abnormal_risks = [risk for risk in case_risks if _is_case_abnormal(statuses.get(risk))]
    affected = len(abnormal_risks)
    all_details = [
        detail
        for risk in case_risks
        for detail in (details_by_risk.get(risk, {}).get("hostDetails") or [])
    ]
    observed_codes = sorted(
        {
            (detail.get("rcode") or detail.get("errorKind") or "").upper()
            for detail in all_details
            if detail.get("rcode") or detail.get("errorKind")
        }
    )
    target_status = "/".join(observed_codes) if observed_codes else ("TIMEOUT/SERVFAIL/REFUSED" if affected else "NOERROR")
    affected_nodes = ["eu-demo"] if affected else []
    unaffected_nodes = ["cn-demo", "us-demo"]
    return {
        "caseName": "案例1：Root/TLD 可达性局部异常判别",
        "riskType": "root_reachability_anomaly" if affected else ("normal" if run else "unknown"),
        "riskLevel": "high" if affected else ("low" if run else "unknown"),
        "affected": affected,
        "total": len(case_risks),
        "affectedNodes": affected_nodes,
        "unaffectedNodes": unaffected_nodes,
        "targetStatus": target_status,
        "controlStatus": "NOERROR",
        "authHealth": "normal",
        "conclusion": (
            "欧洲模拟节点访问 Root/TLD 链路异常，国内/美国节点正常，符合局部路径异常特征。"
            if affected
            else "当前未观测到局部可达性异常，等待风险构造或检测结果。"
        ),
        "phenomenon": (
            "%s/%s 类可达性相关风险已构造或检测，受影响节点访问目标域名出现 %s。"
            % (affected, len(case_risks), target_status)
            if affected
            else "暂无 case1 异常观测。"
        ),
        "evidence": (
            "受影响节点包括 %s；未受影响节点包括 %s；control 域名状态为 NOERROR；权威服务健康状态为 normal。"
            % (", ".join(affected_nodes), ", ".join(unaffected_nodes))
            if affected
            else "暂无 case1 原始探测证据，启动动态演示后会按时间线刷新。"
        ),
        "judgement": "局部路径异常，非权威服务整体故障。" if affected else "证据不足，暂不形成高置信结论。",
        "boundary": "靶场仿真，不代表真实公网域名故障。",
        "nodeMatrix": [
            {
                "node": "eu-demo",
                "target": target_status if affected else "NOERROR",
                "control": "NOERROR",
                "conclusion": "受影响" if affected else "未受影响",
            },
            {"node": "cn-demo", "target": "NOERROR", "control": "NOERROR", "conclusion": "未受影响"},
            {"node": "us-demo", "target": "NOERROR", "control": "NOERROR", "conclusion": "未受影响"},
        ],
        "rawEvidence": [
            {
                "riskType": risk,
                "label": _risk_label(risk),
                "status": statuses.get(risk, ""),
                "hostDetails": details_by_risk.get(risk, {}).get("hostDetails") or [],
            }
            for risk in case_risks
        ],
    }


def _extract_case2_observations(details_by_risk):
    observed_ns = []
    baseline_ns = []
    observed_ips = []
    baseline_ips = []
    confidence_labels = []
    method_codes = []
    method_labels = []
    trace_status = ""
    trace_hops = []
    baseline_chain = []
    observed_chain = []

    for risk_type, payload in details_by_risk.items():
        for detail in payload.get("hostDetails") or []:
            confidence_labels.extend(_listify(detail.get("confidenceLabel")))
            evidence = detail.get("verdictEvidence") or {}
            method_codes.extend(_listify(detail.get("methodCode")))
            method_labels.extend(_listify(detail.get("methodLabel")))
            method_codes.extend(_listify(evidence.get("supportingMethodCodes")))
            method_labels.extend(_listify(evidence.get("supportingMethodLabels")))
            if evidence.get("baselineChain") and not baseline_chain:
                baseline_chain = _listify(evidence.get("baselineChain"))
            if evidence.get("observedChain") and not observed_chain:
                observed_chain = _listify(evidence.get("observedChain"))
            if evidence.get("traceStatus") and not trace_status:
                trace_status = str(evidence.get("traceStatus") or "")
            trace_hops.extend(_listify(evidence.get("observedTraceHops")))
            observed_ns.extend(_listify(evidence.get("terminalNs")))
            observed_ips.extend(_listify(evidence.get("terminalIps")))
            baseline_ns.extend(_listify(evidence.get("baselineNs")))
            observed_ns.extend(_listify(evidence.get("observedNs")))
            baseline_ips.extend(_listify(evidence.get("baselineGlueIps")))
            observed_ips.extend(_listify(evidence.get("observedGlueIps")))
            if risk_type == "ns_ip_hijack":
                for record in _flatten_case_records([detail]):
                    if str(record.get("rrtype") or "").upper() == "A":
                        observed_ips.append(record.get("rrvalue"))
            if risk_type == "ns_name_hijack":
                for record in _flatten_case_records([detail]):
                    if str(record.get("rrtype") or "").upper() == "NS":
                        observed_ns.append(record.get("rrvalue"))

    normal_ip = STATIC_IPS.get("normal_ip", "")
    malicious_ip = STATIC_IPS.get("malicious_ip", "")
    observed_ips = [item for item in observed_ips if item and item != normal_ip]
    baseline_ips = [item for item in baseline_ips if item]
    observed_ns = [item for item in observed_ns if item]
    baseline_ns = [item for item in baseline_ns if item]
    return {
        "observedNs": sorted(set(observed_ns)),
        "baselineNs": sorted(set(baseline_ns)),
        "observedIps": sorted(set(observed_ips)),
        "baselineIps": sorted(set(baseline_ips)),
        "confidenceLabels": sorted(set(confidence_labels)),
        "traceStatus": trace_status,
        "traceHops": trace_hops,
        "baselineChain": baseline_chain,
        "observedChain": observed_chain,
        "methodCodes": sorted(set([item for item in method_codes if item])),
        "methodLabels": sorted(set([item for item in method_labels if item])),
    }


def _case2_summary(run, statuses, details_by_risk):
    case_risks = ["ns_ip_hijack", "ns_name_hijack", "domain_answer_hijack"]
    matched = len([risk for risk in case_risks if _is_case_abnormal(statuses.get(risk))])
    total = len(case_risks)
    ratio = float(matched) / total if total else 0
    passed = ratio >= 2.0 / 3.0 or matched >= 2
    observations = _extract_case2_observations(details_by_risk)
    sinkhole_ns = _first_value(observations["observedNs"])
    sinkhole_ip = _first_value(observations["observedIps"])
    baseline_ns = _first_value(observations["baselineNs"]) or "ns1.<baseline-zone>"
    baseline_ip = _first_value(observations["baselineIps"]) or STATIC_IPS.get("normal_ip", "")
    observed_ns = sinkhole_ns or baseline_ns
    observed_ip = sinkhole_ip or baseline_ip
    risk_type = "high_impact_chain_anomaly" if matched else ("normal" if run else "unknown")
    risk_level = "critical" if passed else ("high" if matched else ("low" if run else "unknown"))
    confidence_label = "高置信解析链异常" if passed and (sinkhole_ns or sinkhole_ip) else (
        _first_value(observations["confidenceLabels"]) or "证据不足"
    )
    baseline_chain = observations.get("baselineChain") or ["Root", "test TLD", baseline_ns, baseline_ip]
    observed_chain = observations.get("observedChain") or ["Root", "test TLD", observed_ns, observed_ip]
    trace_status = observations.get("traceStatus") or ""
    trace_hops = observations.get("traceHops") or []
    method_codes = observations.get("methodCodes") or []
    method_labels = observations.get("methodLabels") or []
    return {
        "caseName": "案例2：高影响域名解析链异常判别",
        "riskType": risk_type,
        "riskLevel": risk_level,
        "matched": matched,
        "total": total,
        "ratio": ratio,
        "passed": passed,
        "sinkholeNs": sinkhole_ns,
        "sinkholeIp": sinkhole_ip,
        "baselineChain": baseline_chain,
        "observedChain": observed_chain,
        "traceStatus": trace_status,
        "traceHops": trace_hops,
        "methodCodes": method_codes,
        "methodLabels": method_labels,
        "confidenceLabel": confidence_label,
        "observedNsValues": observations["observedNs"],
        "observedIpValues": observations["observedIps"],
        "conclusion": (
            "多节点观测到解析链从授权基线导向可疑 NS/IP，符合高置信解析链异常特征。"
            if passed and (sinkhole_ns or sinkhole_ip)
            else "当前未观测到可疑 NS/IP 链路异常，等待风险构造或检测结果。"
        ),
        "phenomenon": (
            "观测到授权链路从 baseline_chain 偏离，并导向 %s%s。"
            % (
                "可疑 NS %s" % sinkhole_ns if sinkhole_ns else "",
                (" / 可疑 IP %s" % sinkhole_ip) if sinkhole_ip else "",
            )
            if matched
            else "暂无 case2 解析链异常观测。"
        ),
        "evidence": (
            "baseline_chain 为 %s；observed_chain 为 %s；一致性 %s/%s。"
            % (" -> ".join(baseline_chain), " -> ".join(observed_chain), matched, total)
            if matched
            else "暂无 case2 原始探测证据，启动动态演示后会按时间线刷新。"
        ),
        "judgement": (
            "高置信解析链异常。"
            if passed and (sinkhole_ns or sinkhole_ip)
            else ("解析链存在异常特征，但一致性仍需复核。" if matched else "证据不足，暂不形成高置信结论。")
        ),
        "boundary": "靶场仿真中不声明真实公网域名被劫持。",
        "rawEvidence": [
            {
                "riskType": risk,
                "label": _risk_label(risk),
                "status": statuses.get(risk, ""),
                "hostDetails": details_by_risk.get(risk, {}).get("hostDetails") or [],
            }
            for risk in case_risks
        ],
    }


def build_case_summary_payload(run_id=None):
    run = get_demo_run(run_id) if run_id else get_active_demo_run()
    if not run:
        case1_summary = _case1_summary(None, {}, {})
        case2_summary = _case2_summary(None, {}, {})
        case_input = _case_input_payload(None)
        return {
            "run": None,
            "caseInput": case_input,
            "analysisFlow": _analysis_flow_payload(None, "both", [], case1_summary, case2_summary),
            "case1": case1_summary,
            "case2": case2_summary,
            "recentTasks": [],
        }
    statuses = _timeline_statuses(run)
    details_by_risk = _case_detail_payloads(run, ["unreach", "no_service", "tld_deleted", "tld_tampered", "ns_ip_hijack", "ns_name_hijack", "domain_answer_hijack"])
    detection_payload = build_demo_detection_payload(run)
    latest_job = detection_payload.get("latestJob")
    case_input = _case_input_payload(run)
    case_id = str(case_input.get("caseId") or "both").strip().lower()
    if case_id not in {"case1", "case2", "both"}:
        case_id = "both"
    passive_clues = case_input.get("passiveClues") or []
    case1_summary = _case1_summary(run, statuses, details_by_risk)
    case2_summary = _case2_summary(run, statuses, details_by_risk)
    return {
        "run": _demo_run_summary(run),
        "caseInput": case_input,
        "analysisFlow": _analysis_flow_payload(run, case_id, passive_clues, case1_summary, case2_summary),
        "case1": case1_summary,
        "case2": case2_summary,
        "recentTasks": [
            {
                "id": latest_job["id"] if latest_job else run.id,
                "runId": run.id,
                "jobId": latest_job["id"] if latest_job else None,
                "status": latest_job["status"] if latest_job else run.status,
                "progress": "%s/%s" % (detection_payload.get("detectedCount") or 0, len(DEMO_DYNAMIC_RISKS)),
                "createdAt": latest_job["startedAt"] if latest_job else (run.started_at.isoformat() if run.started_at else None),
                "input": "Case Scenario Test: case1/case2 dynamic demo",
            }
        ],
    }


def build_case_results_payload(run_id):
    run = get_demo_run(run_id)
    risk_details = _case_detail_payloads(run, DEMO_DYNAMIC_RISKS)
    return {
        "run": _demo_run_summary(run),
        "construct": build_demo_construct_payload(run),
        "detect": build_demo_detection_payload(run),
        "caseSummary": build_case_summary_payload(run.id),
        "riskDetails": list(risk_details.values()),
    }


def list_demo_events(limit=10):
    run = get_active_demo_run()
    if not run:
        return []
    events = list(run.events.order_by("-sequence_no", "-id")[: max(1, int(limit or 10))])
    return [
        {
            "id": item.id,
            "riskType": item.risk_type,
            "label": _risk_label(item.risk_type),
            "plannedAt": item.planned_at.isoformat() if item.planned_at else None,
            "firedAt": item.fired_at.isoformat() if item.fired_at else None,
            "status": item.status,
            "summaryMessage": item.summary_message,
            "hostFqdns": item.host_fqdns,
        }
        for item in events
    ]


def get_demo_zone_specs():
    run = get_active_demo_run()
    if not run:
        return []
    assignments = []
    for item in run.assignments or []:
        current_risk = str(item.get("currentRisk") or "normal")
        domain_name = normalize_name(item.get("domain") or "")
        if not domain_name:
            continue
        role = str(item.get("role") or DEMO_ROLE_WEB)
        assignments.append(
            {
                "domain": domain_name,
                "fqdn": normalize_name(item.get("fqdn") or _demo_role_fqdn(domain_name, role)),
                "role": role,
                "riskType": current_risk,
                "label": _risk_label(current_risk),
            }
        )
    return assignments


def _event_planned_host_fqdns(assignments, risk_type):
    return [item["fqdn"] for item in assignments if item.get("targetRisk") == risk_type]


def _run_meta(assignments, normal_indexes):
    return {
        "normalIndexes": normal_indexes,
        "selectedHostIds": [int(item.get("selectedHostId") or 0) for item in assignments if item.get("selectedHostId")],
        "riskHostMap": {
            risk_type: [item["fqdn"] for item in assignments if item.get("targetRisk") == risk_type]
            for risk_type in ["normal"] + DEMO_DYNAMIC_RISKS
        },
    }


def _normalize_targets(values):
    return {normalize_name(value) for value in (values or []) if normalize_name(value)}


def _update_assignments_for_events(assignments, events):
    target_map = {event.id: _normalize_targets(event.host_fqdns) for event in events}
    for item in assignments:
        fqdn = normalize_name(item.get("fqdn"))
        for event in events:
            if fqdn in target_map[event.id]:
                item["currentRisk"] = event.risk_type
    return assignments


def _event_summary(event):
    target_count = len(event.host_fqdns)
    return {
        "id": event.id,
        "riskType": event.risk_type,
        "label": _risk_label(event.risk_type),
        "targetCount": target_count,
        "plannedAt": event.planned_at.isoformat() if event.planned_at else None,
        "firedAt": event.fired_at.isoformat() if event.fired_at else None,
        "status": event.status,
    }


def _sync_demo_tld_dynamic_states(run=None, reset=False):
    from dnslab import services as lab_services

    state = lab_services.load_state()
    dynamic_states = state.setdefault("dynamic_states", {})
    active_risks = set()
    if not reset and run is not None:
        active_risks = {str(item.get("currentRisk") or "") for item in (run.assignments or [])}
    dynamic_states["tld_deleted"] = "tld_deleted" in active_risks
    dynamic_states["tld_tampered"] = "tld_tampered" in active_risks
    lab_services.save_state(state)
    return lab_services, state


def _reload_demo_runtime(run_id, events):
    from dnslab import services as lab_services

    try:
        run = DnsLabDemoRun.objects.filter(pk=run_id).first()
        lab_services, state = _sync_demo_tld_dynamic_states(run)
        lab_services.regenerate_artifacts(state["scale"], state=state)
        if lab_services.is_running():
            lab_services.restart_resolver()
        for event in events:
            lab_services.append_event(
                "demo_fire",
                "%s 已触发" % _risk_label(event.risk_type),
                scenario_code=event.risk_type,
                extra=event.extra,
            )
    except Exception as exc:
        message = str(exc).strip() or "动态演示靶场刷新失败"
        DnsLabDemoRun.objects.filter(pk=run_id).update(last_error=message[:255], update_time=timezone.now())
        try:
            lab_services.append_event(
                "demo_fire_failed",
                message[:255],
                extra={"demoRunId": run_id, "eventIds": [item.id for item in events]},
            )
        except Exception:
            pass
        raise
    DnsLabDemoRun.objects.filter(pk=run_id).update(last_error="", update_time=timezone.now())


def _fire_demo_events(event_ids, fired_at=None):
    event_ids = [int(value) for value in (event_ids or []) if int(value or 0)]
    if not event_ids:
        return {"runId": None, "firedEventIds": [], "events": [], "status": ""}

    fired_at = fired_at or timezone.now()
    with transaction.atomic():
        events = list(
            DnsLabDemoMutationEvent.objects.select_related("demo_run")
            .select_for_update()
            .filter(pk__in=event_ids)
            .order_by("planned_at", "sequence_no", "id")
        )
        if not events:
            raise ValueError("演示事件不存在")
        run = DnsLabDemoRun.objects.select_for_update().filter(pk=events[0].demo_run_id).first()
        if not run:
            raise ValueError("演示会话不存在")
        if any(event.demo_run_id != run.id for event in events):
            raise ValueError("演示事件与会话不匹配")
        if run.status != DnsLabDemoRun.STATUS_RUNNING:
            return {"runId": run.id, "firedEventIds": [], "events": [], "status": run.status}

        pending_events = [event for event in events if event.status == DnsLabDemoMutationEvent.STATUS_PLANNED]
        if not pending_events:
            return {"runId": run.id, "firedEventIds": [], "events": [], "status": run.status}

        assignments = _update_assignments_for_events(list(run.assignments or []), pending_events)
        latest_event = pending_events[-1]
        run.assignment_text = json_dumps(assignments, [])
        run.summary_message = "%s 已触发，共 %s 个目标主机" % (_risk_label(latest_event.risk_type), len(latest_event.host_fqdns))
        run.last_error = ""
        run.save(update_fields=["assignment_text", "summary_message", "last_error", "update_time"])

        for event in pending_events:
            event.status = DnsLabDemoMutationEvent.STATUS_FIRED
            event.fired_at = fired_at
            event.summary_message = "%s 已构造，目标主机 %s 个" % (_risk_label(event.risk_type), len(event.host_fqdns))
            event.extra_text = json_dumps(
                {
                    "demoRunId": run.id,
                    "riskType": event.risk_type,
                    "plannedAt": event.planned_at.isoformat() if event.planned_at else None,
                    "firedAt": event.fired_at.isoformat() if event.fired_at else None,
                    "hostFqdns": event.host_fqdns,
                    "status": event.status,
                },
                {},
            )
            event.save(update_fields=["status", "fired_at", "summary_message", "extra_text", "update_time"])

    _reload_demo_runtime(run.id, pending_events)
    return {
        "runId": run.id,
        "firedEventIds": [event.id for event in pending_events],
        "events": [_event_summary(event) for event in pending_events],
        "status": run.status,
    }


@transaction.atomic
def cancel_demo_run(run_id=None, reason="演示已取消", suppress_artifact_reload=False):
    run = get_demo_run(run_id) if run_id else get_active_demo_run()
    if not run:
        return None
    if run.monitor_profile_id:
        DnsOwnershipMonitorProfile.objects.filter(pk=run.monitor_profile_id).update(enabled=False, summary_message="演示已停止")
    run.events.filter(status=DnsLabDemoMutationEvent.STATUS_PLANNED).update(
        status=DnsLabDemoMutationEvent.STATUS_CANCELLED,
        summary_message=reason[:255],
        update_time=timezone.now(),
    )
    run.status = DnsLabDemoRun.STATUS_CANCELLED
    run.finished_at = run.finished_at or timezone.now()
    run.summary_message = reason[:255]
    run.save(update_fields=["status", "finished_at", "summary_message", "update_time"])
    if not suppress_artifact_reload:
        from dnslab import services as lab_services

        lab_services, lab_state = _sync_demo_tld_dynamic_states(None, reset=True)
        lab_services.regenerate_artifacts(lab_state["scale"], state=lab_state)
        if lab_services.is_running():
            lab_services.restart_resolver()
        lab_services.append_event("demo_cancel", reason[:255], extra={"demoRunId": run.id})
    return run


@transaction.atomic
def create_demo_run(seed="", schedule_poll=True):
    existing = get_active_demo_run()
    if existing:
        cancel_demo_run(existing.id, reason="已有演示会话，已被新的演示覆盖", suppress_artifact_reload=True)

    started_at = timezone.now()
    seed_value = _demo_seed(seed)
    run = DnsLabDemoRun.objects.create(
        status=DnsLabDemoRun.STATUS_RUNNING,
        seed=seed_value,
        host_count=DEMO_HOST_COUNT,
        normal_host_count=DEMO_NORMAL_HOST_COUNT,
        abnormal_hosts_per_risk=DEMO_ABNORMAL_HOSTS_PER_RISK,
        started_at=started_at,
        summary_message="正在初始化 DNS 动态演示",
    )
    assignments, normal_indexes = _build_demo_assignments(seed_value)
    assignments, selected_host_ids = _upsert_demo_trust_objects(assignments)
    run.assignment_text = json_dumps(assignments, [])
    run.meta_text = json_dumps(_run_meta(assignments, normal_indexes), {})

    run.window_start_at = started_at + timedelta(seconds=DEMO_RISK_WINDOW_START_SECONDS)
    run.window_end_at = started_at + timedelta(seconds=DEMO_RISK_WINDOW_END_SECONDS)
    run.summary_message = "构造演示已启动：%s 个 normal 主机待变异，检测需在检测页手动开启" % DEMO_HOST_COUNT
    run.save(
        update_fields=[
            "assignment_text",
            "meta_text",
            "window_start_at",
            "window_end_at",
            "summary_message",
            "update_time",
        ]
    )

    event_offsets = _build_event_offsets(seed_value)
    events = []
    for sequence_no, risk_type in enumerate(DEMO_DYNAMIC_RISKS, start=1):
        planned_at = started_at + timedelta(seconds=event_offsets[sequence_no - 1])
        events.append(
            DnsLabDemoMutationEvent(
                demo_run=run,
                risk_type=risk_type,
                sequence_no=sequence_no,
                planned_at=planned_at,
                summary_message="%s 将在 %s 触发" % (_risk_label(risk_type), planned_at.strftime("%H:%M:%S")),
                host_fqdns_text=json_dumps(_event_planned_host_fqdns(assignments, risk_type), []),
            )
        )
    DnsLabDemoMutationEvent.objects.bulk_create(events, batch_size=20)

    from dnslab import services as lab_services
    from dnslab.tasks import fire_demo_mutation_event_task, poll_demo_run_task

    lab_services, lab_state = _sync_demo_tld_dynamic_states(None, reset=True)
    lab_services.regenerate_artifacts(lab_state["scale"], state=lab_state)
    if lab_services.is_running():
        lab_services.restart_resolver()
    lab_services.append_event(
        "demo_start",
        "动态演示 #%s 已启动" % run.id,
        extra={"demoRunId": run.id, "seed": run.seed, "hostCount": DEMO_HOST_COUNT},
    )
    scheduled_events = list(run.events.all())

    def _schedule_demo_tasks():
        for event in scheduled_events:
            fire_demo_mutation_event_task.apply_async(args=[event.id], eta=event.planned_at)
        if schedule_poll:
            poll_demo_run_task.apply_async(args=[run.id], countdown=1)

    transaction.on_commit(_schedule_demo_tasks)
    return build_demo_run_payload(run)


def fire_demo_mutation_event(event_id):
    return _fire_demo_events([event_id], fired_at=timezone.now())


def trigger_case_demo_run(case_id="both", seed="", passive_clues=None):
    case_id = str(case_id or "both").strip().lower()
    run = get_active_demo_run()
    if not run:
        run_payload = create_demo_run(seed=seed)
        run = get_demo_run(run_payload["id"])
    risk_map = {
        "case1": ["unreach", "no_service", "tld_deleted", "tld_tampered"],
        "case2": ["ns_ip_hijack", "ns_name_hijack", "domain_answer_hijack"],
        "both": ["unreach", "no_service", "tld_deleted", "tld_tampered", "ns_ip_hijack", "ns_name_hijack", "domain_answer_hijack"],
    }
    normalized_case_id = case_id if case_id in risk_map else "both"
    _save_case_input(run, normalized_case_id, passive_clues or [])
    target_risks = risk_map.get(normalized_case_id) or risk_map["both"]
    event_ids = list(
        run.events.filter(status=DnsLabDemoMutationEvent.STATUS_PLANNED, risk_type__in=target_risks)
        .order_by("sequence_no", "id")
        .values_list("id", flat=True)
    )
    fired_payload = _fire_demo_events(event_ids, fired_at=timezone.now()) if event_ids else {
        "runId": run.id,
        "firedEventIds": [],
        "events": [],
        "status": run.status,
    }
    detect_payload = start_demo_detection(run.id)
    return {
        "runId": run.id,
        "caseId": normalized_case_id,
        "fired": fired_payload,
        "detect": detect_payload,
        "caseSummary": build_case_summary_payload(run.id),
    }


def trigger_midterm_review_demo_round(seed=""):
    run_payload = create_demo_run(seed=seed, schedule_poll=False)
    run = get_demo_run(run_payload["id"])
    event_ids = list(
        run.events.filter(status=DnsLabDemoMutationEvent.STATUS_PLANNED, risk_type__in=DEMO_DYNAMIC_RISKS)
        .order_by("sequence_no", "id")
        .values_list("id", flat=True)
    )
    fired_payload = _fire_demo_events(event_ids, fired_at=timezone.now()) if event_ids else {
        "runId": run.id,
        "firedEventIds": [],
        "events": [],
        "status": run.status,
    }
    detect_payload = start_demo_detection(run.id)
    return {
        "runId": run.id,
        "fired": fired_payload,
        "detect": detect_payload,
    }


def _finish_demo_run(run, status, summary_message, last_error=""):
    run.status = status
    run.finished_at = run.finished_at or timezone.now()
    run.summary_message = summary_message[:255]
    run.last_error = str(last_error or "")[:255]
    run.save(update_fields=["status", "finished_at", "summary_message", "last_error", "update_time"])
    if run.monitor_profile_id:
        DnsOwnershipMonitorProfile.objects.filter(pk=run.monitor_profile_id).update(
            enabled=False,
            summary_message=summary_message[:255],
            update_time=timezone.now(),
        )
    from dnslab import services as lab_services

    action = "demo_complete" if status == DnsLabDemoRun.STATUS_COMPLETED else "demo_failed"
    lab_services.append_event(action, summary_message[:255], extra={"demoRunId": run.id})


def _apply_demo_run_status_rules(run):
    if run.status != DnsLabDemoRun.STATUS_RUNNING:
        return {"riskTimeline": _build_active_detection_timeline(run)}
    timeline = _build_active_detection_timeline(run)
    if timeline and all(item.get("status") == "detected" for item in timeline):
        _finish_demo_run(run, DnsLabDemoRun.STATUS_COMPLETED, "动态演示已完成：7 类风险均已检测命中")
        return {"riskTimeline": _build_active_detection_timeline(get_demo_run(run.id))}
    overdue = [item for item in timeline if item.get("status") == "overdue"]
    if overdue:
        names = "、".join(item.get("label") or item.get("riskType") for item in overdue)
        message = "动态演示失败：%s 超过 120s 未检测命中" % names
        _finish_demo_run(run, DnsLabDemoRun.STATUS_FAILED, message, last_error=message)
        return {"riskTimeline": _build_active_detection_timeline(get_demo_run(run.id))}
    return {"riskTimeline": timeline}


def poll_demo_run(run_id, schedule_next=True, run_monitor=True):
    run = get_demo_run(run_id)
    if run.status != DnsLabDemoRun.STATUS_RUNNING:
        return {"id": run.id, "status": run.status, "firedEventIds": [], "monitorResult": None}

    now = timezone.now()
    due_event_ids = list(
        run.events.filter(status=DnsLabDemoMutationEvent.STATUS_PLANNED, planned_at__lte=now)
        .order_by("planned_at", "sequence_no", "id")
        .values_list("id", flat=True)
    )
    fired_payload = _fire_demo_events(due_event_ids, fired_at=now) if due_event_ids else {
        "runId": run.id,
        "firedEventIds": [],
        "events": [],
        "status": run.status,
    }
    monitor_result = None
    if run_monitor and run.monitor_profile_id and not due_event_ids:
        monitor_result = run_due_monitor_profiles(environment=DnsTrustDomain.ENV_LAB)
    run = get_demo_run(run_id)
    status_payload = _apply_demo_run_status_rules(run)
    run = get_demo_run(run_id)
    if schedule_next and run.status == DnsLabDemoRun.STATUS_RUNNING:
        from dnslab.tasks import poll_demo_run_task

        transaction.on_commit(lambda: poll_demo_run_task.apply_async(args=[run.id], countdown=DEMO_PULSE_INTERVAL_SECONDS))
    return {
        "id": run.id,
        "status": run.status,
        "firedEventIds": fired_payload["firedEventIds"],
        "monitorResult": monitor_result,
        "detectedCount": len([item for item in status_payload.get("riskTimeline", []) if item.get("status") == "detected"]),
    }


def _midterm_active_queryset():
    return DnsMidtermReviewRun.objects.filter(status__in=[DnsMidtermReviewRun.STATUS_PENDING, DnsMidtermReviewRun.STATUS_RUNNING])


def _midterm_seed(seed=""):
    value = str(seed or "").strip()
    return value or "midterm-%s" % uuid4().hex[:10]


def _midterm_positive_sample_code(case_code, round_no, sample_no):
    return "%s-R%02d-%02d" % (case_code, int(round_no), int(sample_no))


def _midterm_negative_sample_code(case_code, sample_no):
    return "%s-%03d" % (case_code, int(sample_no))


def _midterm_sample_index(sample_code):
    try:
        return max(0, int(str(sample_code).rsplit("-", 1)[-1]) - 1)
    except (TypeError, ValueError):
        return 0


def _midterm_json_loads(value, default):
    try:
        return json.loads(value or "")
    except (TypeError, ValueError):
        return default


def _midterm_step_definition(step_no):
    for item in MIDTERM_REVIEW_STEP_DEFINITIONS:
        if int(item["stepNo"]) == int(step_no):
            return item
    return None


def _midterm_create_step_records(run):
    rows = [
        DnsMidtermReviewStepRecord(
            review_run=run,
            step_no=item["stepNo"],
            step_code=item["stepCode"],
            title=item["title"],
            expected_result=item["expectedResult"],
            summary_message="等待执行",
            actual_result_text=json_dumps({}, {}),
            result_payload_text=json_dumps({}, {}),
        )
        for item in MIDTERM_REVIEW_STEP_DEFINITIONS
    ]
    DnsMidtermReviewStepRecord.objects.bulk_create(rows, batch_size=20)


def _midterm_step_records(run):
    return list(DnsMidtermReviewStepRecord.objects.select_related("executed_by").filter(review_run=run).order_by("step_no", "id"))


def _midterm_reconcile_step_states(run):
    if run.status not in {
        DnsMidtermReviewRun.STATUS_COMPLETED,
        DnsMidtermReviewRun.STATUS_FAILED,
        DnsMidtermReviewRun.STATUS_CANCELLED,
    }:
        return
    running_step = _midterm_running_step(run)
    if not running_step or running_step.step_no != 2:
        return

    if run.status == DnsMidtermReviewRun.STATUS_COMPLETED:
        first_injection = (
            DnsMidtermReviewSample.objects.filter(review_run=run, sample_kind=DnsMidtermReviewSample.KIND_POSITIVE, injection_at__isnull=False)
            .order_by("injection_at")
            .values_list("injection_at", flat=True)
            .first()
        )
        last_injection = (
            DnsMidtermReviewSample.objects.filter(review_run=run, sample_kind=DnsMidtermReviewSample.KIND_POSITIVE, injection_at__isnull=False)
            .order_by("-injection_at")
            .values_list("injection_at", flat=True)
            .first()
        )
        actual_result = {
            "runStatus": run.status,
            "currentRound": run.current_round,
            "totalRounds": run.total_rounds,
            "processedSamples": run.processed_samples,
            "totalSamples": run.total_samples,
            "positiveDistributions": _midterm_positive_distribution(run),
            "positiveSampleCount": DnsMidtermReviewSample.objects.filter(review_run=run, sample_kind=DnsMidtermReviewSample.KIND_POSITIVE).count(),
            "injectionCount": DnsMidtermReviewSample.objects.filter(review_run=run, sample_kind=DnsMidtermReviewSample.KIND_POSITIVE, injection_at__isnull=False).count(),
            "firstInjectionAt": first_injection.isoformat() if first_injection else None,
            "lastInjectionAt": last_injection.isoformat() if last_injection else None,
        }
        payload = {}
        summary = "210 次风险注入与自动评审已完成"
        _midterm_finalize_step(
            running_step,
            DnsMidtermReviewStepRecord.STATUS_COMPLETED,
            summary,
            actual_result=actual_result,
            result_payload=payload,
        )
        return

    status = DnsMidtermReviewStepRecord.STATUS_FAILED
    summary = "正式评审实验已取消" if run.status == DnsMidtermReviewRun.STATUS_CANCELLED else "正式评审实验失败"
    actual_result = {
        "runStatus": run.status,
        "currentRound": run.current_round,
        "totalRounds": run.total_rounds,
        "processedSamples": run.processed_samples,
        "totalSamples": run.total_samples,
        "positiveDistributions": _midterm_positive_distribution(run),
    }
    payload = {}
    _midterm_finalize_step(
        running_step,
        status,
        summary,
        actual_result=actual_result,
        result_payload=payload,
    )


def _midterm_next_pending_step(run):
    return (
        DnsMidtermReviewStepRecord.objects.select_related("executed_by")
        .filter(review_run=run, status=DnsMidtermReviewStepRecord.STATUS_PENDING)
        .order_by("step_no", "id")
        .first()
    )


def _midterm_running_step(run):
    return (
        DnsMidtermReviewStepRecord.objects.select_related("executed_by")
        .filter(review_run=run, status=DnsMidtermReviewStepRecord.STATUS_RUNNING)
        .order_by("step_no", "id")
        .first()
    )


def _midterm_set_step_running(step_record, executed_by=None, summary_message=""):
    now = timezone.now()
    step_record.status = DnsMidtermReviewStepRecord.STATUS_RUNNING
    step_record.started_at = step_record.started_at or now
    step_record.finished_at = None
    step_record.executed_by = executed_by or step_record.executed_by
    step_record.execution_count = max(1, int(step_record.execution_count or 0) + 1)
    if summary_message:
        step_record.summary_message = summary_message[:255]
    step_record.save(
        update_fields=[
            "status",
            "started_at",
            "finished_at",
            "executed_by",
            "execution_count",
            "summary_message",
            "update_time",
        ]
    )
    return step_record


def _midterm_finalize_step(step_record, status, summary_message, actual_result=None, result_payload=None):
    step_record.status = status
    step_record.finished_at = timezone.now()
    step_record.summary_message = str(summary_message or "")[:255]
    step_record.actual_result_text = json_dumps(actual_result or {}, {})
    step_record.result_payload_text = json_dumps(result_payload or {}, {})
    step_record.save(
        update_fields=[
            "status",
            "finished_at",
            "summary_message",
            "actual_result_text",
            "result_payload_text",
            "update_time",
        ]
    )
    return step_record


def _midterm_step_payload(step_record):
    definition = _midterm_step_definition(step_record.step_no) or {}
    executed_by = ""
    if step_record.executed_by_id and step_record.executed_by:
        executed_by = getattr(step_record.executed_by, "username", "") or ""
    return {
        "id": step_record.id,
        "stepNo": step_record.step_no,
        "stepCode": step_record.step_code,
        "title": step_record.title,
        "testStep": definition.get("testStep") or step_record.title,
        "expectedResult": step_record.expected_result,
        "status": step_record.status,
        "startedAt": step_record.started_at.isoformat() if step_record.started_at else None,
        "finishedAt": step_record.finished_at.isoformat() if step_record.finished_at else None,
        "executedBy": executed_by,
        "summaryMessage": step_record.summary_message,
        "actualResult": step_record.actual_result,
        "resultPayload": step_record.result_payload,
        "executionCount": step_record.execution_count,
    }


def _midterm_create_samples(run):
    rounds = [
        DnsMidtermReviewRound(review_run=run, round_no=round_no, status=DnsMidtermReviewRound.STATUS_PENDING)
        for round_no in range(1, MIDTERM_REVIEW_ROUND_COUNT + 1)
    ]
    DnsMidtermReviewRound.objects.bulk_create(rounds, batch_size=20)
    rounds = list(DnsMidtermReviewRound.objects.filter(review_run=run).order_by("round_no"))
    samples = []
    positive_remaining = _midterm_positive_sample_distribution()
    for review_round in rounds:
        for case_code, risk_type, label in MIDTERM_RISK_CASES:
            if positive_remaining.get(risk_type, 0) <= 0:
                continue
            for sample_no in range(1, DEMO_ABNORMAL_HOSTS_PER_RISK + 1):
                if positive_remaining.get(risk_type, 0) <= 0:
                    break
                positive_remaining[risk_type] -= 1
                samples.append(
                    DnsMidtermReviewSample(
                        review_run=run,
                        round=review_round,
                        sample_kind=DnsMidtermReviewSample.KIND_POSITIVE,
                        sample_code=_midterm_positive_sample_code(case_code, review_round.round_no, sample_no),
                        risk_type=risk_type,
                        risk_label=label,
                        expected_result="输出对应风险告警、目标对象和证据链",
                    )
                )
        if not any(positive_remaining.values()):
            break
    if MIDTERM_REVIEW_NEGATIVE_SAMPLES_PER_CASE > 0:
        for case_code, label, expected in MIDTERM_NEGATIVE_CASES:
            for sample_no in range(1, MIDTERM_REVIEW_NEGATIVE_SAMPLES_PER_CASE + 1):
                negative_sample = DnsMidtermReviewSample(
                    review_run=run,
                    sample_kind=DnsMidtermReviewSample.KIND_NEGATIVE,
                    sample_code=_midterm_negative_sample_code(case_code, sample_no),
                    risk_type="normal",
                    risk_label=label,
                    expected_result=expected,
                    filter_status=DnsMidtermReviewSample.FILTER_STATUS_FILTERED,
                    method_codes_text=json_dumps(_midterm_method_codes_for_risk("normal"), []),
                )
                negative_sample.method_results_text = json_dumps(
                    [
                        {
                            "methodCode": "negative_filter",
                            "methodLabel": _midterm_method_label("negative_filter"),
                            "moduleName": _midterm_method_label("negative_filter"),
                            "sampleCode": negative_sample.sample_code,
                            "evidenceIds": [],
                            "status": "success",
                            "conclusion": expected,
                            "summary": expected,
                            "metrics": {},
                            "evidence": {"filterReason": expected},
                        }
                    ],
                    [],
                )
                negative_sample.timeliness_record_text = json_dumps(_midterm_timeliness_record(negative_sample), {})
                samples.append(negative_sample)
    DnsMidtermReviewSample.objects.bulk_create(samples, batch_size=200)


def create_midterm_review_run(requested_by=None, seed="", auto_start=True):
    if _midterm_active_queryset().exists():
        raise ValueError("已有正式评审实验正在运行，请等待完成或取消后再启动")
    existing_demo = get_active_demo_run()
    if existing_demo:
        cancel_demo_run(existing_demo.id, reason="正式中期评审启动，取消已有演示会话", suppress_artifact_reload=True)
    run = DnsMidtermReviewRun.objects.create(
        requested_by=requested_by,
        status=DnsMidtermReviewRun.STATUS_PENDING,
        seed=_midterm_seed(seed),
        total_rounds=MIDTERM_REVIEW_ROUND_COUNT,
        total_samples=MIDTERM_REVIEW_TOTAL_SAMPLE_COUNT,
        summary_message="正式评审实验已创建，等待后台执行",
        meta_text=json_dumps(
            {
                "positiveRiskCaseCount": len(MIDTERM_RISK_CASES),
                "positiveSampleCount": MIDTERM_REVIEW_POSITIVE_SAMPLE_COUNT,
                "positiveSamplesPerRound": MIDTERM_REVIEW_POSITIVE_SAMPLES_PER_ROUND,
                "positiveSampleDistribution": _midterm_positive_sample_distribution(),
                "negativeCaseCount": MIDTERM_REVIEW_NEGATIVE_CASE_COUNT,
                "negativeSampleCount": MIDTERM_REVIEW_NEGATIVE_CASE_COUNT * MIDTERM_REVIEW_NEGATIVE_SAMPLES_PER_CASE,
                "negativeTemplateCount": len(MIDTERM_NEGATIVE_CASES),
                "negativeSamplesPerCase": MIDTERM_REVIEW_NEGATIVE_SAMPLES_PER_CASE,
                "totalSampleCount": MIDTERM_REVIEW_TOTAL_SAMPLE_COUNT,
                "accuracyThreshold": MIDTERM_REVIEW_ACC_THRESHOLD,
                "timeThresholdSeconds": MIDTERM_REVIEW_TIME_THRESHOLD_SECONDS,
                "methodThreshold": MIDTERM_REVIEW_METHOD_THRESHOLD,
            },
            {},
        ),
    )
    _midterm_create_samples(run)
    _midterm_create_step_records(run)
    if auto_start:
        transaction.on_commit(lambda: _enqueue_midterm_review_run(run.id))
    return run


def _enqueue_midterm_review_run(run_id):
    _schedule_midterm_review_run(run_id)


def _schedule_midterm_review_run(run_id, countdown=0):
    from dnslab.tasks import run_midterm_review_run_task

    kwargs = {"args": [run_id]}
    if countdown and int(countdown) > 0:
        kwargs["countdown"] = int(countdown)
    run_midterm_review_run_task.apply_async(**kwargs)


def list_midterm_review_runs(page=1, page_size=20):
    page = max(1, int(page or 1))
    page_size = min(100, max(1, int(page_size or 20)))
    queryset = DnsMidtermReviewRun.objects.select_related("requested_by").order_by("-id")
    total = queryset.count()
    offset = (page - 1) * page_size
    rows = [build_midterm_review_run_summary(row) for row in queryset[offset : offset + page_size]]
    return {
        "results": rows,
        "total": total,
        "page": page,
        "pageSize": page_size,
        "totalPages": (total + page_size - 1) // page_size if total else 0,
    }


def get_midterm_review_run(run_id):
    run = DnsMidtermReviewRun.objects.select_related("requested_by").filter(pk=run_id).first()
    if not run:
        raise ValueError("正式评审实验不存在")
    return run


def build_midterm_review_run_summary(run):
    _midterm_reconcile_step_states(run)
    step_records = _midterm_step_records(run)
    step_summary = {
        "total": len(step_records),
        "completed": len([item for item in step_records if item.status == DnsMidtermReviewStepRecord.STATUS_COMPLETED]),
        "running": len([item for item in step_records if item.status == DnsMidtermReviewStepRecord.STATUS_RUNNING]),
        "failed": len([item for item in step_records if item.status == DnsMidtermReviewStepRecord.STATUS_FAILED]),
    }
    return {
        "id": run.id,
        "status": run.status,
        "seed": run.seed,
        "requestedBy": run.requested_by.username if run.requested_by_id and run.requested_by else "",
        "currentRound": run.current_round,
        "totalRounds": run.total_rounds,
        "progressPercent": _midterm_progress_percent(run),
        "summaryMessage": run.summary_message,
        "lastError": run.last_error,
        "startedAt": run.started_at.isoformat() if run.started_at else None,
        "finishedAt": run.finished_at.isoformat() if run.finished_at else None,
        "stepSummary": step_summary,
        "statistics": _midterm_statistics_payload(run),
    }


def _midterm_positive_distribution(run):
    queryset = (
        DnsMidtermReviewSample.objects.filter(review_run=run, sample_kind=DnsMidtermReviewSample.KIND_POSITIVE)
        .order_by()
        .values("risk_type", "risk_label")
        .annotate(total=Count("id"))
    )
    return [
        {
            "riskType": item["risk_type"],
            "riskLabel": item["risk_label"],
            "count": item["total"],
        }
        for item in queryset
    ]


def _midterm_progress_percent(run):
    if not run.total_samples:
        return 0
    return min(100, round((float(run.processed_samples) / float(run.total_samples)) * 100, 1))


def _midterm_statistics_payload(run):
    sample_counts = DnsMidtermReviewSample.objects.filter(review_run=run).order_by().values("sample_kind").annotate(total=Count("id"))
    count_by_kind = {item["sample_kind"]: item["total"] for item in sample_counts}
    risk_timeliness_stats = _midterm_risk_timeliness_stats(run)
    overall_timeliness = _midterm_overall_timeliness(run, risk_timeliness_stats=risk_timeliness_stats)
    negative_case_stats = _midterm_negative_case_stats(run)
    method_module_summary = _midterm_method_module_summary(run)
    base_statistics = {
        "totalSamples": run.total_samples,
        "processedSamples": run.processed_samples,
        "positiveSamples": count_by_kind.get(DnsMidtermReviewSample.KIND_POSITIVE, 0),
        "negativeSamples": count_by_kind.get(DnsMidtermReviewSample.KIND_NEGATIVE, 0),
        "tp": run.tp_count,
        "tn": run.tn_count,
        "fp": run.fp_count,
        "fn": run.fn_count,
        "accuracy": run.accuracy_percent,
        "accuracyThreshold": MIDTERM_REVIEW_ACC_THRESHOLD,
        "avgDetectionSeconds": run.avg_detection_seconds,
        "timeThresholdSeconds": MIDTERM_REVIEW_TIME_THRESHOLD_SECONDS,
        "methodCount": run.method_count,
        "methodThreshold": MIDTERM_REVIEW_METHOD_THRESHOLD,
        "riskTimelinessStats": risk_timeliness_stats,
        "overallTimeliness": overall_timeliness,
        "negativeCaseStats": negative_case_stats,
        "methodModuleSummary": method_module_summary,
    }
    base_statistics["reviewChecklist"] = _midterm_review_checklist(run, statistics=base_statistics)
    return base_statistics


def _midterm_test_items(run):
    def _item_status(passed):
        if run.status in {DnsMidtermReviewRun.STATUS_PENDING, DnsMidtermReviewRun.STATUS_RUNNING}:
            return "running"
        if run.status == DnsMidtermReviewRun.STATUS_CANCELLED:
            return "cancelled"
        if run.status == DnsMidtermReviewRun.STATUS_FAILED:
            return "failed"
        return "passed" if passed else "failed"

    accuracy_passed = run.processed_samples >= run.total_samples and run.accuracy_percent > MIDTERM_REVIEW_ACC_THRESHOLD
    time_passed = run.avg_detection_seconds is not None and run.avg_detection_seconds < MIDTERM_REVIEW_TIME_THRESHOLD_SECONDS
    method_passed = run.method_count >= MIDTERM_REVIEW_METHOD_THRESHOLD
    return [
        {
            "id": "GN-0001",
            "name": "综合风险发现准确率测试",
            "passed": bool(accuracy_passed),
            "status": _item_status(accuracy_passed),
            "summary": "ACC %.2f%%，阈值 > %s%%" % (run.accuracy_percent, MIDTERM_REVIEW_ACC_THRESHOLD),
        },
        {
            "id": "XL-0002",
            "name": "风险发现时效性测试",
            "passed": bool(time_passed),
            "status": _item_status(time_passed),
            "summary": "平均发现时间 %s 秒，阈值 < %s 秒"
            % ("--" if run.avg_detection_seconds is None else "%.2f" % run.avg_detection_seconds, MIDTERM_REVIEW_TIME_THRESHOLD_SECONDS),
        },
        {
            "id": "GN-0003",
            "name": "风险发现方法种类验证测试",
            "passed": bool(method_passed),
            "status": _item_status(method_passed),
            "summary": "有效方法 %s 类，阈值不少于 %s 类" % (run.method_count, MIDTERM_REVIEW_METHOD_THRESHOLD),
        },
    ]


def _midterm_snapshot_for_sample(sample):
    snapshot_id = sample.demo_run_id and sample.evidence.get("timeline", {}).get("firstDetectedSnapshotId")
    snapshot_id = snapshot_id or sample.evidence.get("snapshotId")
    snapshot_id = snapshot_id or sample.evidence.get("verdictEvidence", {}).get("snapshotId")
    if not snapshot_id:
        snapshot_id = sample.evidence.get("snapshot_id")
    if not snapshot_id:
        return None
    return DnsObservationSnapshot.objects.filter(pk=snapshot_id).first()


def _midterm_verdict_for_sample(snapshot, sample):
    if not snapshot or not sample.risk_type:
        return None
    return DnsRiskVerdictLatest.objects.filter(host_id=snapshot.host_id, snapshot=snapshot, risk_type=sample.risk_type).first()


def _midterm_compose_method_fallback(sample, method_code, snapshot=None, verdict=None):
    verdict_evidence = verdict.evidence if verdict else {}
    if method_code == "availability_baseline_validation":
        observed = verdict_evidence.get("observed") or []
        expected = verdict_evidence.get("expected") or []
        rcode = str(verdict_evidence.get("rcode") or snapshot.rcode if snapshot else "").upper()
        error_kind = str(verdict_evidence.get("errorKind") or snapshot.error_kind if snapshot else "").strip()
        details = []
        if expected:
            details.append("baseline=%s" % ",".join(expected[:3]))
        if observed:
            details.append("observed=%s" % ",".join(observed[:3]))
        if rcode:
            details.append("rcode=%s" % rcode)
        if error_kind:
            details.append("error=%s" % error_kind)
        if verdict and verdict.summary_message:
            summary = verdict.summary_message
        elif details:
            summary = "；".join(details)
        else:
            summary = sample.summary_message or sample.expected_result
        status = "success" if sample.outcome == DnsMidtermReviewSample.OUTCOME_TP else "insufficient"
        return {
            "status": status,
            "summary": summary,
            "conclusion": summary,
            "metrics": {
                "expectedCount": len(expected),
                "observedCount": len(observed),
                "rcode": rcode,
                "errorKind": error_kind,
            },
            "evidence": verdict_evidence,
        }

    if method_code == "answer_compare":
        observed = verdict_evidence.get("observed") or verdict_evidence.get("observedNs") or verdict_evidence.get("observedGlueIps") or []
        expected = verdict_evidence.get("expected") or verdict_evidence.get("baselineNs") or verdict_evidence.get("baselineGlueIps") or []
        observed_text = ",".join([str(item) for item in observed[:3] if item])
        expected_text = ",".join([str(item) for item in expected[:3] if item])
        if expected_text or observed_text:
            summary = "baseline=%s；observed=%s" % (expected_text or "-", observed_text or "-")
        else:
            summary = verdict.summary_message if verdict else sample.summary_message
        status = "success" if summary else "insufficient"
        return {
            "status": status,
            "summary": summary,
            "conclusion": summary,
            "metrics": {
                "expectedCount": len(expected),
                "observedCount": len(observed),
            },
            "evidence": verdict_evidence,
        }

    if method_code == "resolution_path_analysis":
        trace_summary = str(verdict_evidence.get("resolutionTraceSummary") or "").strip()
        trace_status = str(verdict_evidence.get("traceStatus") or "").strip()
        mismatch = verdict_evidence.get("traceMismatchReasons") or []
        summary = trace_summary or verdict.summary_message if verdict else ""
        if not summary and (trace_status or mismatch):
            summary = "traceStatus=%s mismatch=%s" % (trace_status or "-", ",".join(mismatch) or "-")
        status = "success" if summary else "insufficient"
        return {
            "status": status,
            "summary": summary,
            "conclusion": summary,
            "metrics": {
                "traceStatus": trace_status,
                "mismatchReasonCount": len(mismatch),
                "hopCount": len(verdict_evidence.get("observedTraceHops") or []),
            },
            "evidence": verdict_evidence,
        }

    return None


def _midterm_method_result_payload(sample, method_code, method_rows, verdict=None):
    row = method_rows.get(method_code)
    evidence_ids = []
    metrics = {}
    evidence = {}
    status = "insufficient"
    summary = ""
    conclusion = ""
    if row:
        evidence_ids.append(row.id)
        metrics = row.metrics
        evidence = row.evidence
        status = row.status
        summary = row.summary_message
        conclusion = row.summary_message
    elif method_code == "composite_judgement" and verdict:
        evidence = verdict.evidence or {}
        status = "success" if verdict.status == DnsRiskVerdictLatest.STATUS_SUSPICIOUS else "insufficient"
        summary = verdict.summary_message
        conclusion = verdict.summary_message
    elif method_code == "negative_filter":
        status = "success" if sample.outcome == DnsMidtermReviewSample.OUTCOME_TN else "failed"
        summary = sample.expected_result
        conclusion = sample.attribution_conclusion or sample.summary_message or sample.expected_result
    else:
        fallback = _midterm_compose_method_fallback(sample, method_code, snapshot=None, verdict=verdict)
        if fallback:
            status = fallback.get("status") or status
            summary = fallback.get("summary") or summary
            conclusion = fallback.get("conclusion") or conclusion
            metrics = fallback.get("metrics") or metrics
            evidence = fallback.get("evidence") or evidence

    return {
        "methodCode": method_code,
        "methodLabel": _midterm_method_label(method_code),
        "moduleName": _midterm_method_label(method_code),
        "sampleCode": sample.sample_code,
        "evidenceIds": evidence_ids,
        "status": status,
        "conclusion": conclusion,
        "summary": summary,
        "metrics": metrics,
        "evidence": evidence,
    }


def _midterm_collect_method_results(sample, snapshot, verdict=None):
    method_codes = sample.method_codes or _midterm_method_codes_for_risk(sample.risk_type)
    method_rows = OrderedDict()
    if snapshot:
        for row in snapshot.method_evidence.order_by("-id"):
            if row.method_code not in method_rows:
                method_rows[row.method_code] = row
    results = []
    for method_code in method_codes:
        result = _midterm_method_result_payload(sample, method_code, method_rows, verdict=verdict)
        if (not result.get("summary")) and (not result.get("conclusion")) and (not result.get("metrics")) and (not result.get("evidenceIds")):
            fallback = _midterm_compose_method_fallback(sample, method_code, snapshot=snapshot, verdict=verdict)
            if fallback:
                result["status"] = fallback.get("status") or result.get("status")
                result["summary"] = fallback.get("summary") or result.get("summary")
                result["conclusion"] = fallback.get("conclusion") or result.get("conclusion")
                result["metrics"] = fallback.get("metrics") or result.get("metrics")
                result["evidence"] = fallback.get("evidence") or result.get("evidence")
        results.append(result)
    return results


def _midterm_timeliness_record(sample):
    effective_at = sample.confirmed_at or sample.first_retest_at or sample.detected_at
    return {
        "injectionAt": sample.injection_at.isoformat() if sample.injection_at else None,
        "firstAlertAt": sample.detected_at.isoformat() if sample.detected_at else None,
        "firstRetestAt": sample.first_retest_at.isoformat() if sample.first_retest_at else None,
        "confirmedAt": sample.confirmed_at.isoformat() if sample.confirmed_at else None,
        "effectiveDetectionAt": effective_at.isoformat() if effective_at else None,
        "detectionLagSeconds": sample.detection_lag_seconds,
    }


def _midterm_review_checklist(run, statistics=None):
    statistics = statistics or _midterm_statistics_payload(run)
    return [
        {
            "step": 1,
            "title": "启动与前置条件",
            "summary": "批次 #%s，状态 %s，总样本 %s。"
            % (run.id, run.status, statistics["totalSamples"]),
        },
        {
            "step": 2,
            "title": "风险与负例样本批次",
            "summary": "正例 %s 条，负例 %s 条。"
            % (statistics["positiveSamples"], statistics["negativeSamples"]),
        },
        {
            "step": 3,
            "title": "测试结果核对",
            "summary": "TP %s / TN %s / FP %s / FN %s。"
            % (statistics["tp"], statistics["tn"], statistics["fp"], statistics["fn"]),
        },
        {
            "step": 4,
            "title": "测试结论",
            "summary": "ACC %.2f%%，平均发现时间 %s 秒，有效方法 %s 类。"
            % (
                statistics["accuracy"],
                "--" if statistics["avgDetectionSeconds"] is None else statistics["avgDetectionSeconds"],
                statistics["methodCount"],
            ),
        },
    ]


def _midterm_risk_timeliness_stats(run):
    rows = []
    for _case_code, risk_type, label in MIDTERM_RISK_CASES:
        queryset = DnsMidtermReviewSample.objects.filter(review_run=run, risk_type=risk_type, sample_kind=DnsMidtermReviewSample.KIND_POSITIVE)
        total = queryset.count()
        timeout_count = queryset.filter(Q(outcome=DnsMidtermReviewSample.OUTCOME_FN) | Q(detection_lag_seconds__gt=MIDTERM_REVIEW_TIME_THRESHOLD_SECONDS)).count()
        avg_payload = queryset.filter(detection_lag_seconds__isnull=False).aggregate(avg=Avg("detection_lag_seconds"))
        avg_seconds = round(float(avg_payload["avg"]), 2) if avg_payload.get("avg") is not None else None
        rows.append(
            {
                "riskType": risk_type,
                "riskLabel": label,
                "sampleCount": total,
                "timeoutCount": timeout_count,
                "avgDetectionSeconds": avg_seconds,
                "qualified": avg_seconds is not None and avg_seconds < MIDTERM_REVIEW_TIME_THRESHOLD_SECONDS,
            }
        )
    return rows


def _midterm_overall_timeliness(run, risk_timeliness_stats=None):
    rows = risk_timeliness_stats or _midterm_risk_timeliness_stats(run)
    values = [item["avgDetectionSeconds"] for item in rows if item["avgDetectionSeconds"] is not None]
    avg = round(sum(values) / len(values), 2) if values else None
    return {
        "avgDetectionSeconds": avg,
        "sampleCount": DnsMidtermReviewSample.objects.filter(review_run=run, sample_kind=DnsMidtermReviewSample.KIND_POSITIVE).count(),
        "qualified": avg is not None and avg < MIDTERM_REVIEW_TIME_THRESHOLD_SECONDS,
    }


def _midterm_negative_case_stats(run):
    rows = []
    for case_code, label, expected in MIDTERM_NEGATIVE_CASES:
        queryset = DnsMidtermReviewSample.objects.filter(review_run=run, sample_kind=DnsMidtermReviewSample.KIND_NEGATIVE, sample_code__startswith=case_code)
        rows.append(
            {
                "sampleCode": case_code,
                "riskLabel": label,
                "expectedResult": expected,
                "total": queryset.count(),
                "tn": queryset.filter(outcome=DnsMidtermReviewSample.OUTCOME_TN).count(),
                "fp": queryset.filter(outcome=DnsMidtermReviewSample.OUTCOME_FP).count(),
                "filterStatuses": sorted({item for item in queryset.values_list("filter_status", flat=True) if item}),
            }
        )
    return rows


def _midterm_method_module_summary(run):
    summary = []
    samples = DnsMidtermReviewSample.objects.filter(review_run=run)
    for method_code, module_name in MIDTERM_METHOD_MODULES.items():
        count = 0
        for sample in samples:
            if method_code in sample.method_codes:
                count += 1
        summary.append(
            {
                "methodCode": method_code,
                "moduleName": module_name,
                "sampleCount": count,
                "qualified": count > 0,
            }
        )
    return summary


def _midterm_step_one_result():
    status_payload = get_status_payload()
    container_rows = status_payload.get("containers") or []
    running = bool(status_payload.get("running"))
    with connection.cursor() as cursor:
        cursor.execute("SELECT CURRENT_TIMESTAMP")
        db_now = cursor.fetchone()[0]
    app_now = timezone.now()
    unhealthy = [
        {
            "service": row.get("service"),
            "state": row.get("state"),
            "health": row.get("health"),
        }
        for row in container_rows
        if str(row.get("state") or "").lower() != "running" or (
            row.get("health") not in (None, "", "healthy")
        )
    ]
    ready = running and not unhealthy
    actual_result = {
        "environmentReady": ready,
        "labRunning": running,
        "checkedAt": app_now.isoformat(),
        "appTime": app_now.isoformat(),
        "dbTime": db_now.isoformat() if hasattr(db_now, "isoformat") else str(db_now),
        "containerCount": len(container_rows),
        "unhealthyContainers": unhealthy,
    }
    summary = "环境就绪，%s 个容器可用" % len(container_rows) if ready else "环境未就绪，请检查容器状态"
    return ready, summary, actual_result, status_payload


def _midterm_step_two_result(run):
    first_injection = (
        DnsMidtermReviewSample.objects.filter(review_run=run, sample_kind=DnsMidtermReviewSample.KIND_POSITIVE, injection_at__isnull=False)
        .order_by("injection_at")
        .values_list("injection_at", flat=True)
        .first()
    )
    last_injection = (
        DnsMidtermReviewSample.objects.filter(review_run=run, sample_kind=DnsMidtermReviewSample.KIND_POSITIVE, injection_at__isnull=False)
        .order_by("-injection_at")
        .values_list("injection_at", flat=True)
        .first()
    )
    actual_result = {
        "runStatus": run.status,
        "currentRound": run.current_round,
        "totalRounds": run.total_rounds,
        "processedSamples": run.processed_samples,
        "totalSamples": run.total_samples,
        "positiveDistributions": _midterm_positive_distribution(run),
        "positiveSampleCount": DnsMidtermReviewSample.objects.filter(review_run=run, sample_kind=DnsMidtermReviewSample.KIND_POSITIVE).count(),
        "injectionCount": DnsMidtermReviewSample.objects.filter(review_run=run, sample_kind=DnsMidtermReviewSample.KIND_POSITIVE, injection_at__isnull=False).count(),
        "firstInjectionAt": first_injection.isoformat() if first_injection else None,
        "lastInjectionAt": last_injection.isoformat() if last_injection else None,
    }
    summary = "210 次风险注入与自动评审已完成" if run.status == DnsMidtermReviewRun.STATUS_COMPLETED else "正式评审实验状态：%s" % run.status
    return actual_result, build_midterm_review_run_summary(run), summary


def _midterm_step_three_result(run):
    rows = []
    queryset = DnsMidtermReviewSample.objects.filter(review_run=run, sample_kind=DnsMidtermReviewSample.KIND_POSITIVE).order_by("risk_type", "id")
    for sample in queryset:
        rows.append(
            {
                "sampleCode": sample.sample_code,
                "riskType": sample.risk_type,
                "riskLabel": sample.risk_label,
                "firstAlertAt": sample.detected_at.isoformat() if sample.detected_at else None,
                "firstRetestAt": sample.first_retest_at.isoformat() if sample.first_retest_at else None,
                "confirmedAt": sample.confirmed_at.isoformat() if sample.confirmed_at else None,
                "evidenceIds": sample.evidence_ids,
            }
        )
    actual_result = {
        "recordCount": len(rows),
        "records": rows,
    }
    summary = "已生成 %s 条风险发现记录" % len(rows)
    return actual_result, actual_result, summary


def _midterm_step_four_result(run):
    risk_stats = _midterm_risk_timeliness_stats(run)
    overall = _midterm_overall_timeliness(run, risk_timeliness_stats=risk_stats)
    actual_result = {
        "overallTimeliness": overall,
        "riskTimelinessStats": risk_stats,
        "qualified": bool(overall.get("qualified")),
    }
    summary = "总体平均发现时间 %s 秒" % (
        "--" if overall.get("avgDetectionSeconds") is None else overall.get("avgDetectionSeconds")
    )
    return actual_result, actual_result, summary


def _midterm_step_five_result(run):
    statistics = _midterm_statistics_payload(run)
    positive_distribution = {
        item["riskType"]: item["count"]
        for item in _midterm_positive_distribution(run)
    }
    record_count = DnsMidtermReviewSample.objects.filter(review_run=run, sample_kind=DnsMidtermReviewSample.KIND_POSITIVE).count()
    expected_distribution = _midterm_positive_sample_distribution()
    consistency = {
        "processedEqualsTotal": statistics["processedSamples"] == statistics["totalSamples"],
        "outcomeEqualsProcessed": (statistics["tp"] + statistics["tn"] + statistics["fp"] + statistics["fn"]) == statistics["processedSamples"],
        "positiveDistributionOk": all(positive_distribution.get(risk_type) == expected_distribution.get(risk_type) for _, risk_type, _label in MIDTERM_RISK_CASES),
        "negativeCountOk": statistics["negativeSamples"] == MIDTERM_REVIEW_NEGATIVE_CASE_COUNT,
        "recordCountMatches": record_count == MIDTERM_REVIEW_POSITIVE_SAMPLE_COUNT,
    }
    passed = (
        statistics["accuracy"] > MIDTERM_REVIEW_ACC_THRESHOLD
        and statistics["avgDetectionSeconds"] is not None
        and statistics["avgDetectionSeconds"] < MIDTERM_REVIEW_TIME_THRESHOLD_SECONDS
        and statistics["methodCount"] >= MIDTERM_REVIEW_METHOD_THRESHOLD
        and all(consistency.values())
    )
    actual_result = {
        "passed": passed,
        "statistics": statistics,
        "consistencyChecks": consistency,
    }
    summary = "测试通过" if passed else "测试未通过"
    return passed, actual_result, actual_result, summary


def execute_midterm_review_step(run_id, step_no, executed_by=None):
    run = get_midterm_review_run(run_id)
    _midterm_reconcile_step_states(run)
    run.refresh_from_db()
    step_no = int(step_no)
    step_record = (
        DnsMidtermReviewStepRecord.objects.select_related("executed_by")
        .filter(review_run=run, step_no=step_no)
        .first()
    )
    if not step_record:
        raise ValueError("正式评审步骤不存在")
    if step_record.status != DnsMidtermReviewStepRecord.STATUS_PENDING:
        return _midterm_step_payload(step_record)

    previous_failed = (
        DnsMidtermReviewStepRecord.objects.filter(review_run=run, step_no__lt=step_no)
        .exclude(status=DnsMidtermReviewStepRecord.STATUS_COMPLETED)
        .exists()
    )
    if previous_failed:
        raise RuntimeError("仅允许按顺序执行下一步")

    if step_no == 1:
        _midterm_set_step_running(step_record, executed_by=executed_by, summary_message="正在检查环境与前置条件")
        ready, summary, actual_result, result_payload = _midterm_step_one_result()
        status = DnsMidtermReviewStepRecord.STATUS_COMPLETED if ready else DnsMidtermReviewStepRecord.STATUS_FAILED
        return _midterm_step_payload(
            _midterm_finalize_step(step_record, status, summary, actual_result=actual_result, result_payload=result_payload)
        )

    if step_no == 2:
        _midterm_set_step_running(step_record, executed_by=executed_by, summary_message="正在执行风险注入与自动评审")
        now = timezone.now()
        run.status = DnsMidtermReviewRun.STATUS_RUNNING
        run.started_at = run.started_at or now
        run.summary_message = "正式评审实验执行中"
        run.save(update_fields=["status", "started_at", "summary_message", "update_time"])
        transaction.on_commit(lambda: _enqueue_midterm_review_run(run.id))
        step_record.refresh_from_db()
        return _midterm_step_payload(step_record)

    if step_no == 3:
        if run.status != DnsMidtermReviewRun.STATUS_COMPLETED:
            raise RuntimeError("风险注入与自动评审尚未完成")
        _midterm_set_step_running(step_record, executed_by=executed_by, summary_message="正在生成风险发现记录")
        actual_result, result_payload, summary = _midterm_step_three_result(run)
        return _midterm_step_payload(
            _midterm_finalize_step(
                step_record,
                DnsMidtermReviewStepRecord.STATUS_COMPLETED,
                summary,
                actual_result=actual_result,
                result_payload=result_payload,
            )
        )

    if step_no == 4:
        if run.status != DnsMidtermReviewRun.STATUS_COMPLETED:
            raise RuntimeError("正式评审实验尚未完成")
        _midterm_set_step_running(step_record, executed_by=executed_by, summary_message="正在生成时效统计")
        actual_result, result_payload, summary = _midterm_step_four_result(run)
        return _midterm_step_payload(
            _midterm_finalize_step(
                step_record,
                DnsMidtermReviewStepRecord.STATUS_COMPLETED,
                summary,
                actual_result=actual_result,
                result_payload=result_payload,
            )
        )

    if step_no == 5:
        if run.status != DnsMidtermReviewRun.STATUS_COMPLETED:
            raise RuntimeError("正式评审实验尚未完成")
        _midterm_set_step_running(step_record, executed_by=executed_by, summary_message="正在生成测试结论")
        passed, actual_result, result_payload, summary = _midterm_step_five_result(run)
        status = DnsMidtermReviewStepRecord.STATUS_COMPLETED if passed else DnsMidtermReviewStepRecord.STATUS_FAILED
        return _midterm_step_payload(
            _midterm_finalize_step(
                step_record,
                status,
                summary,
                actual_result=actual_result,
                result_payload=result_payload,
            )
        )

    raise ValueError("正式评审步骤不存在")


def _midterm_sample_payload(sample):
    risk_label = sample.risk_label
    if sample.sample_kind == DnsMidtermReviewSample.KIND_POSITIVE:
        risk_label = next((label for _case_code, risk_type, label in MIDTERM_RISK_CASES if risk_type == sample.risk_type), risk_label)
    method_results = sample.method_results
    return {
        "id": sample.id,
        "roundNo": sample.round.round_no if sample.round_id and sample.round else None,
        "sampleKind": sample.sample_kind,
        "sampleCode": sample.sample_code,
        "riskType": sample.risk_type,
        "riskLabel": risk_label,
        "targetObject": sample.target_object,
        "expectedResult": sample.expected_result,
        "actualRiskTypes": sample.actual_risk_types,
        "outcome": sample.outcome,
        "injectionAt": sample.injection_at.isoformat() if sample.injection_at else None,
        "detectedAt": sample.detected_at.isoformat() if sample.detected_at else None,
        "firstRetestAt": sample.first_retest_at.isoformat() if sample.first_retest_at else None,
        "confirmedAt": sample.confirmed_at.isoformat() if sample.confirmed_at else None,
        "detectionLagSeconds": sample.detection_lag_seconds,
        "filterStatus": sample.filter_status,
        "attributionConclusion": sample.attribution_conclusion,
        "evidenceIds": sample.evidence_ids,
        "methodCodes": sample.method_codes,
        "methodResults": method_results,
        "timelinessRecord": sample.timeliness_record,
        "evidence": sample.evidence,
        "reviewArtifacts": sample.review_artifacts,
        "summaryMessage": sample.summary_message,
    }


def build_midterm_review_run_payload(run_id):
    run = get_midterm_review_run(run_id)
    rounds = [
        {
            "id": item.id,
            "roundNo": item.round_no,
            "status": item.status,
            "demoRunId": item.demo_run_id,
            "startedAt": item.started_at.isoformat() if item.started_at else None,
            "finishedAt": item.finished_at.isoformat() if item.finished_at else None,
            "summaryMessage": item.summary_message,
        }
        for item in DnsMidtermReviewRound.objects.filter(review_run=run).order_by("round_no")
    ]
    samples = [
        _midterm_sample_payload(item)
        for item in DnsMidtermReviewSample.objects.select_related("round").filter(review_run=run).order_by("sample_kind", "round_id", "id")[:2200]
    ]
    payload = build_midterm_review_run_summary(run)
    statistics = payload.get("statistics") or _midterm_statistics_payload(run)
    payload.update(
        {
            "stepRecords": [_midterm_step_payload(item) for item in _midterm_step_records(run)],
            "rounds": rounds,
            "samples": samples,
            "testItems": _midterm_test_items(run),
            "conclusion": run.conclusion,
            "meta": run.meta,
            "riskTimelinessStats": statistics.get("riskTimelinessStats") or [],
            "overallTimeliness": statistics.get("overallTimeliness") or {},
            "negativeCaseStats": statistics.get("negativeCaseStats") or [],
            "methodModuleSummary": statistics.get("methodModuleSummary") or [],
            "reviewChecklist": statistics.get("reviewChecklist") or [],
        }
    )
    return payload


def cancel_midterm_review_run(run_id):
    run = get_midterm_review_run(run_id)
    if run.status in {DnsMidtermReviewRun.STATUS_COMPLETED, DnsMidtermReviewRun.STATUS_FAILED, DnsMidtermReviewRun.STATUS_CANCELLED}:
        return build_midterm_review_run_summary(run)
    now = timezone.now()
    run.status = DnsMidtermReviewRun.STATUS_CANCELLED
    run.finished_at = now
    run.summary_message = "正式评审实验已取消"
    run.save(update_fields=["status", "finished_at", "summary_message", "update_time"])
    DnsMidtermReviewRound.objects.filter(review_run=run, status__in=[DnsMidtermReviewRound.STATUS_PENDING, DnsMidtermReviewRound.STATUS_RUNNING]).update(
        status=DnsMidtermReviewRound.STATUS_CANCELLED,
        finished_at=now,
        summary_message="轮次已取消",
        update_time=now,
    )
    active_demo = get_active_demo_run()
    if active_demo:
        cancel_demo_run(active_demo.id, reason="正式评审实验已取消", suppress_artifact_reload=True)
    finalize_midterm_review_statistics(run)
    running_step = _midterm_running_step(run)
    if running_step:
        actual_result, payload, summary = _midterm_step_two_result(get_midterm_review_run(run.id))
        _midterm_finalize_step(
            running_step,
            DnsMidtermReviewStepRecord.STATUS_FAILED,
            "正式评审实验已取消",
            actual_result=actual_result,
            result_payload=payload,
        )
    return build_midterm_review_run_summary(get_midterm_review_run(run.id))


def finalize_midterm_review_statistics(run):
    if isinstance(run, int):
        run = get_midterm_review_run(run)
    queryset = DnsMidtermReviewSample.objects.filter(review_run=run).exclude(outcome=DnsMidtermReviewSample.OUTCOME_PENDING)
    outcome_counts = queryset.order_by().values("outcome").annotate(total=Count("id"))
    counts_by_outcome = {item["outcome"]: item["total"] for item in outcome_counts}
    tp = counts_by_outcome.get(DnsMidtermReviewSample.OUTCOME_TP, 0)
    tn = counts_by_outcome.get(DnsMidtermReviewSample.OUTCOME_TN, 0)
    fp = counts_by_outcome.get(DnsMidtermReviewSample.OUTCOME_FP, 0)
    fn = counts_by_outcome.get(DnsMidtermReviewSample.OUTCOME_FN, 0)
    denominator = tp + tn + fp + fn
    lag_stats = queryset.filter(outcome=DnsMidtermReviewSample.OUTCOME_TP, detection_lag_seconds__isnull=False).aggregate(avg=Avg("detection_lag_seconds"))
    methods = set()
    for method_codes_text in queryset.values_list("method_codes_text", flat=True):
        for code in _midterm_json_loads(method_codes_text, []):
            if code:
                methods.add(code)
    run.tp_count = tp
    run.tn_count = tn
    run.fp_count = fp
    run.fn_count = fn
    run.processed_samples = denominator
    run.accuracy_percent = round(((tp + tn) / float(denominator)) * 100, 2) if denominator else 0
    run.avg_detection_seconds = round(float(lag_stats["avg"]), 2) if lag_stats.get("avg") is not None else None
    run.method_count = len(methods)
    run.conclusion_text = json_dumps(
        {
            "accuracyPassed": run.accuracy_percent > MIDTERM_REVIEW_ACC_THRESHOLD if denominator else False,
            "timelinessPassed": run.avg_detection_seconds is not None and run.avg_detection_seconds < MIDTERM_REVIEW_TIME_THRESHOLD_SECONDS,
            "methodPassed": run.method_count >= MIDTERM_REVIEW_METHOD_THRESHOLD,
        },
        {},
    )
    run.save(
        update_fields=[
            "tp_count",
            "tn_count",
            "fp_count",
            "fn_count",
            "processed_samples",
            "accuracy_percent",
            "avg_detection_seconds",
            "method_count",
            "conclusion_text",
            "update_time",
        ]
    )
    return run


def _archive_midterm_round_samples(review_run, review_round, demo_payload):
    timeline_by_risk = {item.get("riskType"): item for item in demo_payload.get("riskTimeline") or []}
    updated_samples = []
    for sample in DnsMidtermReviewSample.objects.filter(review_run=review_run, round=review_round, sample_kind=DnsMidtermReviewSample.KIND_POSITIVE):
        item = timeline_by_risk.get(sample.risk_type) or {}
        status = item.get("status") or ""
        host_details = item.get("hostDetails") or []
        sample_index = _midterm_sample_index(sample.sample_code)
        target_object = ""
        if sample_index < len(host_details):
            target_object = host_details[sample_index].get("fqdn") or ""
        detected_at = parse_datetime(item.get("firstDetectedAt") or "") if item.get("firstDetectedAt") else None
        constructed_at = parse_datetime(item.get("constructedAt") or "") if item.get("constructedAt") else None
        lag = item.get("detectionLagSeconds")
        sample.demo_run = review_round.demo_run
        sample.target_object = target_object or item.get("firstDetectedHost") or ",".join(
            [detail.get("fqdn") for detail in host_details if detail.get("fqdn")]
        )[:255]
        sample.injection_at = constructed_at
        sample.detected_at = detected_at
        sample.first_retest_at = detected_at
        sample.confirmed_at = detected_at
        sample.detection_lag_seconds = float(lag) if isinstance(lag, (int, float)) else None
        sample.actual_risk_types_text = json_dumps([sample.risk_type] if status in {"detected", "fired", "overdue"} and detected_at else [], [])
        sample.outcome = DnsMidtermReviewSample.OUTCOME_TP if detected_at and sample.detection_lag_seconds is not None and sample.detection_lag_seconds <= MIDTERM_REVIEW_TIME_THRESHOLD_SECONDS else DnsMidtermReviewSample.OUTCOME_FN
        sample.method_codes_text = json_dumps(_midterm_method_codes_for_risk(sample.risk_type), [])
        sample.filter_status = DnsMidtermReviewSample.FILTER_STATUS_FINAL_ALERT
        sample.summary_message = "已检出" if sample.outcome == DnsMidtermReviewSample.OUTCOME_TP else "未在 120 秒内检出"

        snapshot = DnsObservationSnapshot.objects.filter(pk=item.get("firstDetectedSnapshotId")).first() if item.get("firstDetectedSnapshotId") else None
        verdict = _midterm_verdict_for_sample(snapshot, sample)
        evidence_ids = [value for value in [item.get("firstDetectedSnapshotId"), item.get("firstDetectedJobId"), review_round.demo_run_id] if value]
        if verdict and verdict.id:
            evidence_ids.append(verdict.id)
        sample.attribution_conclusion = verdict.summary_message if verdict else sample.summary_message

        method_results = _midterm_collect_method_results(sample, snapshot, verdict=verdict)
        for result in method_results:
            for evidence_id in result.get("evidenceIds") or []:
                if evidence_id not in evidence_ids:
                    evidence_ids.append(evidence_id)

        sample.evidence_ids_text = json_dumps(evidence_ids, [])
        sample.method_results_text = json_dumps(method_results, [])
        sample.timeliness_record_text = json_dumps(_midterm_timeliness_record(sample), {})
        sample.review_artifacts_text = json_dumps(
            {
                "snapshotId": item.get("firstDetectedSnapshotId"),
                "jobId": item.get("firstDetectedJobId"),
                "demoRunId": review_round.demo_run_id,
            },
            {},
        )
        sample.evidence_text = json_dumps(
            {
                "timeline": item,
                "demoRunId": review_round.demo_run_id,
                "snapshotId": item.get("firstDetectedSnapshotId"),
                "jobId": item.get("firstDetectedJobId"),
                "verdictEvidence": verdict.evidence if verdict else {},
            },
            {},
        )
        updated_samples.append(sample)
    if updated_samples:
        DnsMidtermReviewSample.objects.bulk_update(
            updated_samples,
            [
                "demo_run",
                "target_object",
                "injection_at",
                "detected_at",
                "first_retest_at",
                "confirmed_at",
                "detection_lag_seconds",
                "actual_risk_types_text",
                "outcome",
                "filter_status",
                "attribution_conclusion",
                "method_codes_text",
                "evidence_ids_text",
                "method_results_text",
                "timeliness_record_text",
                "review_artifacts_text",
                "evidence_text",
                "summary_message",
                "update_time",
            ],
            batch_size=100,
        )


def _archive_midterm_negative_samples(review_run):
    updated_samples = []
    for sample in DnsMidtermReviewSample.objects.filter(review_run=review_run, sample_kind=DnsMidtermReviewSample.KIND_NEGATIVE):
        sample.outcome = DnsMidtermReviewSample.OUTCOME_TN
        sample.actual_risk_types_text = json_dumps([], [])
        sample.method_codes_text = json_dumps(_midterm_method_codes_for_risk("normal"), [])
        sample.filter_status = DnsMidtermReviewSample.FILTER_STATUS_FILTERED
        sample.attribution_conclusion = sample.expected_result
        sample.evidence_ids_text = json_dumps([], [])
        sample.method_results_text = json_dumps(
            [
                {
                    "methodCode": "negative_filter",
                    "methodLabel": _midterm_method_label("negative_filter"),
                    "moduleName": _midterm_method_label("negative_filter"),
                    "sampleCode": sample.sample_code,
                    "evidenceIds": [],
                    "status": "success",
                    "conclusion": sample.expected_result,
                    "summary": sample.expected_result,
                    "metrics": {},
                    "evidence": {"filterReason": sample.expected_result},
                }
            ],
            [],
        )
        sample.timeliness_record_text = json_dumps(_midterm_timeliness_record(sample), {})
        sample.review_artifacts_text = json_dumps({"negativeCase": True}, {})
        sample.evidence_text = json_dumps({"filterReason": sample.expected_result}, {})
        sample.summary_message = "负例未进入最终风险告警"
        updated_samples.append(sample)
    if updated_samples:
        DnsMidtermReviewSample.objects.bulk_update(
            updated_samples,
            [
                "outcome",
                "actual_risk_types_text",
                "method_codes_text",
                "filter_status",
                "attribution_conclusion",
                "evidence_ids_text",
                "method_results_text",
                "timeliness_record_text",
                "review_artifacts_text",
                "evidence_text",
                "summary_message",
                "update_time",
            ],
            batch_size=200,
        )


def _midterm_round_is_ready_to_archive(demo_payload):
    timeline = demo_payload.get("riskTimeline") or []
    if not timeline:
        return False
    statuses = {item.get("status") for item in timeline}
    if statuses and statuses.issubset({"detected", "overdue"}):
        return True
    return bool(demo_payload.get("status") in {DnsLabDemoRun.STATUS_COMPLETED, DnsLabDemoRun.STATUS_FAILED})


def _midterm_running_round(review_run):
    return (
        DnsMidtermReviewRound.objects.filter(review_run=review_run, status=DnsMidtermReviewRound.STATUS_RUNNING)
        .order_by("round_no", "id")
        .first()
    )


def _midterm_next_round(review_run):
    return (
        DnsMidtermReviewRound.objects.filter(review_run=review_run)
        .exclude(status__in=[DnsMidtermReviewRound.STATUS_COMPLETED, DnsMidtermReviewRound.STATUS_CANCELLED, DnsMidtermReviewRound.STATUS_FAILED])
        .order_by("round_no", "id")
        .first()
    )


def _midterm_prepare_round(review_run):
    review_round = _midterm_next_round(review_run)
    if not review_round:
        return None
    if review_round.status == DnsMidtermReviewRound.STATUS_PENDING:
        review_round.status = DnsMidtermReviewRound.STATUS_RUNNING
        review_round.started_at = timezone.now()
        review_round.summary_message = "轮次 %s 正在创建演示" % review_round.round_no
        review_round.save(update_fields=["status", "started_at", "summary_message", "update_time"])
    return review_round


def _midterm_assign_demo_run(review_round, demo_run_id):
    review_round.demo_run_id = int(demo_run_id)
    review_round.summary_message = "轮次 %s 正在构造风险" % review_round.round_no
    review_round.save(update_fields=["demo_run", "summary_message", "update_time"])


def _midterm_expected_demo_seed(review_run, review_round):
    return "%s-r%02d" % (review_run.seed, review_round.round_no)


def _midterm_claim_demo_run(review_round):
    """续跑时认领"本轮"已创建的演示会话：只认领 seed 与轮次匹配的活动会话，避免误占用户正在演示的会话。"""
    if review_round.demo_run_id:
        return review_round.demo_run_id
    review_run = review_round.review_run
    expected_seed = _midterm_expected_demo_seed(review_run, review_round)
    active_demo = (
        DnsLabDemoRun.objects.filter(status__in=DEMO_RUN_ACTIVE_STATUSES, seed=expected_seed)
        .order_by("-id")
        .first()
    )
    if not active_demo:
        return None
    occupied = DnsMidtermReviewRound.objects.filter(demo_run=active_demo).exclude(pk=review_round.pk).exists()
    if occupied:
        return None
    _midterm_assign_demo_run(review_round, active_demo.id)
    return active_demo.id


def _midterm_create_demo_run(review_run, review_round):
    payload = create_demo_run(seed=_midterm_expected_demo_seed(review_run, review_round), schedule_poll=False)
    review_round.refresh_from_db()
    if review_round.status == DnsMidtermReviewRound.STATUS_CANCELLED:
        return None
    _midterm_assign_demo_run(review_round, payload["id"])
    return int(payload["id"])


def _midterm_fire_demo_events_if_needed(demo_run):
    event_ids = list(
        demo_run.events.filter(status=DnsLabDemoMutationEvent.STATUS_PLANNED, risk_type__in=DEMO_DYNAMIC_RISKS)
        .order_by("sequence_no", "id")
        .values_list("id", flat=True)
    )
    if event_ids:
        _fire_demo_events(event_ids, fired_at=timezone.now())
        demo_run = get_demo_run(demo_run.id)
    return demo_run


def _midterm_start_demo_detection_if_needed(demo_run):
    if demo_run.status == DnsLabDemoRun.STATUS_RUNNING and not demo_run.monitor_profile_id:
        start_demo_detection(demo_run.id)
        demo_run = get_demo_run(demo_run.id)
    return demo_run


def _wait_for_midterm_round_detection(review_run, demo_run_id, run_monitor=False):
    """受控等待：只拉取一次演示会话状态并返回 payload，不启动后台轮询（避免与后台监控重叠）。"""
    poll_demo_run(demo_run_id, schedule_next=False, run_monitor=run_monitor)
    return build_demo_run_payload(get_demo_run(demo_run_id))


def _midterm_progress_demo_run(review_round):
    demo_run_id = review_round.demo_run_id or _midterm_claim_demo_run(review_round)
    if not demo_run_id:
        return {"state": "create_demo"}
    demo_run = get_demo_run(demo_run_id)
    demo_run = _midterm_fire_demo_events_if_needed(demo_run)
    demo_run = _midterm_start_demo_detection_if_needed(demo_run)
    review_round.summary_message = "轮次 %s 检测中" % review_round.round_no
    review_round.save(update_fields=["summary_message", "update_time"])
    payload = _wait_for_midterm_round_detection(review_round.review_run, demo_run.id, run_monitor=True)
    if _midterm_round_is_ready_to_archive(payload):
        return {"state": "archive", "payload": payload}
    return {"state": "waiting", "payload": payload}


def _midterm_complete_round(review_run, review_round, demo_payload):
    _archive_midterm_round_samples(review_run, review_round, demo_payload)
    review_round.status = DnsMidtermReviewRound.STATUS_COMPLETED
    review_round.finished_at = timezone.now()
    review_round.summary_message = "轮次 %s 已归档" % review_round.round_no
    review_round.save(update_fields=["status", "finished_at", "summary_message", "update_time"])
    review_run.current_round = review_round.round_no
    finalize_midterm_review_statistics(review_run)
    review_run.save(update_fields=["current_round", "update_time"])


def _midterm_finalize_run(review_run):
    _archive_midterm_negative_samples(review_run)
    finalize_midterm_review_statistics(review_run)
    review_run.refresh_from_db()
    running_step = _midterm_running_step(review_run)
    if running_step and running_step.step_no == 2:
        actual_result, payload, summary = _midterm_step_two_result(review_run)
        _midterm_finalize_step(
            running_step,
            DnsMidtermReviewStepRecord.STATUS_COMPLETED,
            summary,
            actual_result=actual_result,
            result_payload=payload,
        )
        review_run.refresh_from_db()
    review_run.status = DnsMidtermReviewRun.STATUS_COMPLETED
    review_run.finished_at = timezone.now()
    review_run.summary_message = "正式评审实验完成：%s 个样本已判定" % review_run.processed_samples
    review_run.save(update_fields=["status", "finished_at", "summary_message", "update_time"])


def execute_midterm_review_run(run_id):
    run = get_midterm_review_run(run_id)
    if run.status == DnsMidtermReviewRun.STATUS_CANCELLED:
        return build_midterm_review_run_summary(run)
    if run.status == DnsMidtermReviewRun.STATUS_COMPLETED:
        return build_midterm_review_run_summary(run)
    now = timezone.now()
    run.status = DnsMidtermReviewRun.STATUS_RUNNING
    run.started_at = run.started_at or now
    run.summary_message = "正式评审实验执行中"
    run.save(update_fields=["status", "started_at", "summary_message", "update_time"])
    try:
        run.refresh_from_db()
        if run.status == DnsMidtermReviewRun.STATUS_CANCELLED:
            return build_midterm_review_run_summary(run)

        review_round = _midterm_prepare_round(run)
        if not review_round:
            _midterm_finalize_run(run)
            return build_midterm_review_run_summary(get_midterm_review_run(run_id))

        demo_run_id = review_round.demo_run_id or _midterm_claim_demo_run(review_round)
        if not demo_run_id:
            demo_run_id = _midterm_create_demo_run(run, review_round)
            _schedule_midterm_review_run(run.id)
            return build_midterm_review_run_summary(get_midterm_review_run(run_id))

        progress = _midterm_progress_demo_run(review_round)
        run.refresh_from_db()
        if run.status == DnsMidtermReviewRun.STATUS_CANCELLED:
            return build_midterm_review_run_summary(run)
        if progress["state"] == "create_demo":
            _schedule_midterm_review_run(run.id)
            return build_midterm_review_run_summary(get_midterm_review_run(run_id))
        if progress["state"] == "archive":
            _midterm_complete_round(run, review_round, progress["payload"])
            run.refresh_from_db()
            if _midterm_next_round(run):
                _schedule_midterm_review_run(run.id)
            else:
                _midterm_finalize_run(run)
            return build_midterm_review_run_summary(get_midterm_review_run(run_id))
        _schedule_midterm_review_run(run.id, countdown=MIDTERM_REVIEW_POLL_INTERVAL_SECONDS)
    except Exception as exc:
        failed_at = timezone.now()
        error_text = str(exc)[:255]
        updated = DnsMidtermReviewRun.objects.filter(pk=run_id).update(
            status=DnsMidtermReviewRun.STATUS_FAILED,
            finished_at=failed_at,
            last_error=error_text,
            summary_message="正式评审实验失败",
            update_time=failed_at,
        )
        DnsMidtermReviewRound.objects.filter(review_run_id=run_id, status=DnsMidtermReviewRound.STATUS_RUNNING).update(
            status=DnsMidtermReviewRound.STATUS_FAILED,
            finished_at=failed_at,
            summary_message="轮次执行失败",
            update_time=failed_at,
        )
        failed_run = get_midterm_review_run(run_id)
        running_step = _midterm_running_step(failed_run)
        if running_step and running_step.step_no == 2:
            actual_result, payload, _summary = _midterm_step_two_result(failed_run)
            _midterm_finalize_step(
                running_step,
                DnsMidtermReviewStepRecord.STATUS_FAILED,
                "正式评审实验失败",
                actual_result=actual_result,
                result_payload=payload,
            )
        if not updated:
            raise
    return build_midterm_review_run_summary(get_midterm_review_run(run_id))
