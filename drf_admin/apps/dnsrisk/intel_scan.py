# -*- coding: utf-8 -*-
"""开放平台检测任务服务层.

第三方情报平台(开源平台)提交域名检测任务:
- POST intel/scan-tasks          提交域名列表(存新表, 不进可信资产库)
- GET  intel/scan-tasks          任务列表
- GET  intel/scan-tasks/{id}     任务进度
- GET  intel/scan-tasks/{id}/results  取该任务检测结果

执行方式: 复用现有 dnsrisk 批量扫描引擎(create_scan_job + run_scan_job_sync)。
提交的域名以「临时资产」形式短暂写入 lab 环境, 检测完成后立即删除,
结果(状态/风险类型/证据)落在本模块的 IntelScanTaskDomain 表, 与资产库无关。
提交列表允许混写主域与子域; 系统会按可注册主域自动归组, 子域仍作为独立 FQDN 检测对象。
"""
import re
import threading
from contextlib import contextmanager

from django.conf import settings
from django.db import connection, transaction
from django.db.models import Count, Q
from django.utils import timezone

from dnsrisk.intel_open import _iso
from dnsrisk.models import IntelScanTask, IntelScanTaskDomain
from dnsrisk.risk_rules import infer_zone_domain

_INTEL_SCAN_LOCK = threading.Lock()
_INTEL_SCAN_DB_LOCK_NAME = "dnsrisk_intel_scan_task"
INTEL_SCAN_TEMP_NOTES_PREFIX = "intel-scan-task="
INTEL_SCAN_DOMAIN_CHUNK = 25


def _is_intel_temp_notes(notes):
    return str(notes or "").startswith(INTEL_SCAN_TEMP_NOTES_PREFIX)


@contextmanager
def _intel_scan_execution_lock():
    """跨进程串行执行情报检测任务。

    情报检测复用 lab 环境的临时可信主机；多 Celery worker 同时运行同名临时资产会互相
    覆盖/删除，因此进程内锁之外再用 MySQL GET_LOCK 做跨进程互斥。其他数据库退回进程锁。
    """
    with _INTEL_SCAN_LOCK:
        db_lock_acquired = False
        lock_name = ""
        if connection.vendor == "mysql":
            lock_name = str(getattr(settings, "INTEL_SCAN_DB_LOCK_NAME", _INTEL_SCAN_DB_LOCK_NAME) or _INTEL_SCAN_DB_LOCK_NAME)
            timeout_seconds = max(1, int(getattr(settings, "INTEL_SCAN_LOCK_TIMEOUT_SECONDS", 600)))
            with connection.cursor() as cursor:
                cursor.execute("SELECT GET_LOCK(%s, %s)", [lock_name, timeout_seconds])
                row = cursor.fetchone()
            if not row or int(row[0] or 0) != 1:
                raise RuntimeError("等待情报扫描任务锁超时，请稍后重试")
            db_lock_acquired = True
        try:
            yield
        finally:
            if db_lock_acquired:
                try:
                    with connection.cursor() as cursor:
                        cursor.execute("SELECT RELEASE_LOCK(%s)", [lock_name])
                except Exception:  # noqa: BLE001
                    pass


def _purge_stale_intel_temp_assets():
    """清理上一次异常/中断遗留的情报临时 lab 资产（调用方必须已持有执行锁）。"""
    from dnsrisk.models import DnsObservationSnapshot, DnsTrustDomain, DnsTrustHost

    stale_host_ids = list(
        DnsTrustHost.objects.filter(notes__startswith=INTEL_SCAN_TEMP_NOTES_PREFIX).values_list("id", flat=True)
    )
    if stale_host_ids:
        DnsObservationSnapshot.objects.filter(host_id__in=stale_host_ids).delete()
        DnsTrustHost.objects.filter(id__in=stale_host_ids).delete()
    DnsTrustDomain.objects.filter(notes__startswith=INTEL_SCAN_TEMP_NOTES_PREFIX).delete()

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}\.)+[a-z0-9-]{2,63}$")
_PREFIX_RE = re.compile(r"^[a-z0-9-]{1,30}$")


def normalize_intel_domains(items):
    max_count = int(getattr(settings, "INTEL_SCAN_TASK_MAX_DOMAINS", 200))
    valid = []
    invalid = []
    for item in items or []:
        value = str(item or "").strip().lower()
        value = re.sub(r"^https?://", "", value).rstrip("/").split("/")[0]
        if not value:
            continue
        if _DOMAIN_RE.match(value):
            if value not in valid:
                valid.append(value)
        else:
            invalid.append(str(item)[:100])
    if not valid:
        raise ValueError("未解析到有效域名")
    if len(valid) > max_count:
        raise ValueError("单次任务域名数上限 %s, 当前提交 %s 个" % (max_count, len(valid)))
    return valid, invalid


def create_intel_scan_task(user, data):
    data = data or {}
    raw_domains = data.get("domains")
    if not raw_domains:
        single_fqdn = data.get("fqdn") or data.get("domain")
        raw_domains = [single_fqdn] if single_fqdn else []
    domains, invalid = normalize_intel_domains(raw_domains)
    prefixes = []
    for item in (data.get("prefixes") or [])[:8]:
        value = str(item or "").strip().lower().strip(".")
        if value and _PREFIX_RE.match(value) and value not in prefixes:
            prefixes.append(value)
    prefixes = prefixes[:5]
    resolver = str(data.get("resolver") or "8.8.8.8").strip() or "8.8.8.8"
    try:
        timeout = float(data.get("timeout") or 3)
    except (TypeError, ValueError):
        timeout = 3.0
    timeout = min(max(timeout, 0.5), 10.0)
    try:
        concurrency = int(data.get("concurrency") or 10)
    except (TypeError, ValueError):
        concurrency = 10
    concurrency = min(max(concurrency, 1), 50)
    submitter = user if (user is not None and getattr(user, "is_authenticated", False)) else None
    # 输入列表可能混写主域和子域：按可注册主域归组，子域仍保留为独立 FQDN 检测对象。
    target_rows = []
    seen_fqdns = set()
    domain_groups = []
    seen_groups = set()
    for submitted_domain in domains:
        zone_domain = infer_zone_domain(submitted_domain) or submitted_domain
        if zone_domain not in seen_groups:
            seen_groups.add(zone_domain)
            domain_groups.append(zone_domain)
        # 提交域名本身必测，前缀主机是额外增加的检测对象；重复 FQDN 只保留一次。
        for fqdn in [submitted_domain] + ["%s.%s" % (prefix, submitted_domain) for prefix in prefixes]:
            if fqdn in seen_fqdns:
                continue
            seen_fqdns.add(fqdn)
            target_rows.append((zone_domain, fqdn))
    with transaction.atomic():
        task = IntelScanTask.objects.create(
            submitter=submitter,
            resolver=resolver,
            timeout_seconds=timeout,
            concurrency=concurrency,
            total_domains=len(domain_groups),
            summary_message="待执行: %s 个域名" % len(domain_groups),
        )
        rows = [
            IntelScanTaskDomain(
                task=task,
                domain=zone_domain,
                fqdn=fqdn,
                status=IntelScanTaskDomain.STATUS_PENDING,
            )
            for zone_domain, fqdn in target_rows
        ]
        IntelScanTaskDomain.objects.bulk_create(rows)
    from dnsrisk.tasks import run_intel_scan_task

    run_intel_scan_task.delay(task.id)
    return task, invalid


def run_intel_scan_task_sync(task_id):
    task = IntelScanTask.objects.filter(pk=task_id).first()
    if not task or task.status in (IntelScanTask.STATUS_COMPLETED, IntelScanTask.STATUS_FAILED):
        return task
    with _intel_scan_execution_lock():
        task = IntelScanTask.objects.filter(pk=task_id).first()
        if not task or task.status in (IntelScanTask.STATUS_COMPLETED, IntelScanTask.STATUS_FAILED):
            return task
        task.status = IntelScanTask.STATUS_RUNNING
        task.started_at = timezone.now()
        task.last_error = ""
        task.save(update_fields=["status", "started_at", "last_error", "update_time"])
        try:
            _execute_intel_scan_task(task)
        except Exception as exc:  # noqa: BLE001
            task.status = IntelScanTask.STATUS_FAILED
            task.last_error = str(exc)[:2000]
            task.finished_at = timezone.now()
            task.save(update_fields=["status", "last_error", "finished_at", "update_time"])
    return task


def _find_prod_trusted_host(fqdn):
    from dnsrisk.models import DnsTrustDomain, DnsTrustHost

    return (
        DnsTrustHost.objects.filter(
            domain__environment=DnsTrustDomain.ENV_PROD,
            fqdn=fqdn,
            baseline_status=DnsTrustHost.STATUS_TRUSTED,
            enabled=True,
        )
        .select_related("domain")
        .order_by("-id")
        .first()
    )


def _copy_prod_baseline_to_temp_host(temp_host, prod_host):
    """把生产可信主机的记录基线和委派基线复制到临时 lab 主机；仅用于本次检测，随后随临时主机删除。"""
    if not temp_host or not prod_host:
        return False
    from dnsrisk.models import DnsTrustDelegationBaseline, DnsTrustRecordBaseline

    prod_records = list(DnsTrustRecordBaseline.objects.filter(host=prod_host))
    prod_delegation = DnsTrustDelegationBaseline.objects.filter(host=prod_host).first()
    if not prod_records and not prod_delegation:
        return False

    DnsTrustRecordBaseline.objects.filter(host=temp_host).delete()
    if prod_records:
        DnsTrustRecordBaseline.objects.bulk_create(
            [
                DnsTrustRecordBaseline(
                    host=temp_host,
                    section=record.section,
                    rrname=record.rrname,
                    rrtype=record.rrtype,
                    rrvalue=record.rrvalue,
                    ttl_min=record.ttl_min,
                    ttl_max=record.ttl_max,
                    is_required=record.is_required,
                    egress_version=record.egress_version or prod_host.baseline_egress_version,
                )
                for record in prod_records
            ],
            batch_size=200,
        )
    if prod_delegation:
        DnsTrustDelegationBaseline.objects.update_or_create(
            host=temp_host,
            defaults={
                "batch": prod_delegation.batch,
                "egress_version": prod_delegation.egress_version or prod_host.baseline_egress_version,
                "ns_names_text": prod_delegation.ns_names_text,
                "glue_ips_text": prod_delegation.glue_ips_text,
                "captured_at": prod_delegation.captured_at,
            },
        )
    else:
        DnsTrustDelegationBaseline.objects.filter(host=temp_host).delete()
    temp_host.baseline_egress_version = prod_host.baseline_egress_version
    temp_host.save(update_fields=["baseline_egress_version", "update_time"])
    return True


def _execute_intel_scan_task(task):
    from dnsrisk.models import (
        DnsBatchScanJob,
        DnsBatchScanResult,
        DnsObservationSnapshot,
        DnsTrustDomain,
        DnsTrustHost,
    )
    from dnsrisk.services import create_scan_job, run_scan_job_sync

    _purge_stale_intel_temp_assets()
    rows = list(task.domains.all().order_by("id"))
    rows_by_domain = {}
    for row in rows:
        rows_by_domain.setdefault(row.domain, []).append(row)
    domain_names = list(rows_by_domain.keys())
    processed = 0
    for offset in range(0, len(domain_names), INTEL_SCAN_DOMAIN_CHUNK):
        chunk = domain_names[offset : offset + INTEL_SCAN_DOMAIN_CHUNK]
        host_ids = []
        row_by_host_id = {}
        temp_domain_ids = []
        temp_host_ids = []
        for apex in chunk:
            domain_row, domain_created = DnsTrustDomain.objects.get_or_create(
                domain=apex,
                environment=DnsTrustDomain.ENV_LAB,
                defaults={"enabled": True, "notes": "intel-scan-task=%s" % task.id},
            )
            if domain_created or _is_intel_temp_notes(domain_row.notes):
                if not domain_created and domain_row.notes != "intel-scan-task=%s" % task.id:
                    domain_row.notes = "intel-scan-task=%s" % task.id
                    domain_row.save(update_fields=["notes", "update_time"])
                if domain_row.id not in temp_domain_ids:
                    temp_domain_ids.append(domain_row.id)
            copied_host_ids = set()
            for row in rows_by_domain[apex]:
                host_row, host_created = DnsTrustHost.objects.get_or_create(
                    domain=domain_row,
                    fqdn=row.fqdn,
                    defaults={
                        "baseline_status": DnsTrustHost.STATUS_TRUSTED,
                        "baseline_source": DnsTrustHost.SOURCE_MANUAL,
                        "enabled": True,
                        "notes": "intel-scan-task=%s" % task.id,
                    },
                )
                if host_created or _is_intel_temp_notes(host_row.notes):
                    if not host_created and host_row.notes != "intel-scan-task=%s" % task.id:
                        host_row.notes = "intel-scan-task=%s" % task.id
                        host_row.save(update_fields=["notes", "update_time"])
                    if host_row.id not in temp_host_ids:
                        temp_host_ids.append(host_row.id)
                    prod_host = _find_prod_trusted_host(row.fqdn)
                    if prod_host and _copy_prod_baseline_to_temp_host(host_row, prod_host):
                        copied_host_ids.add(host_row.id)
                host_ids.append(host_row.id)
                row_by_host_id[host_row.id] = row
            # zone 级风险（NS 名称/Glue IP）比较依赖 apex 主机的基线；即使没有单独提交 apex，
            # 也从生产可信 apex 主机复制一份供本次临时判定使用，但不把它加入扫描对象/结果。
            temp_apex_host = DnsTrustHost.objects.filter(domain=domain_row, fqdn=apex).first()
            if temp_apex_host is None:
                prod_apex_host = _find_prod_trusted_host(apex)
                if prod_apex_host:
                    temp_apex_host, apex_created = DnsTrustHost.objects.get_or_create(
                        domain=domain_row,
                        fqdn=apex,
                        defaults={
                            "baseline_status": DnsTrustHost.STATUS_TRUSTED,
                            "baseline_source": DnsTrustHost.SOURCE_MANUAL,
                            "enabled": True,
                            "notes": "intel-scan-task=%s apex-baseline" % task.id,
                        },
                    )
                    if apex_created and temp_apex_host.id not in temp_host_ids:
                        temp_host_ids.append(temp_apex_host.id)
            if temp_apex_host is not None and _is_intel_temp_notes(temp_apex_host.notes):
                if temp_apex_host.id not in temp_host_ids:
                    temp_apex_host.notes = "intel-scan-task=%s apex-baseline" % task.id
                    temp_apex_host.save(update_fields=["notes", "update_time"])
                    temp_host_ids.append(temp_apex_host.id)
                if temp_apex_host.id not in copied_host_ids:
                    prod_apex_host = _find_prod_trusted_host(apex)
                    if prod_apex_host:
                        _copy_prod_baseline_to_temp_host(temp_apex_host, prod_apex_host)
                        copied_host_ids.add(temp_apex_host.id)
        job = None
        try:
            job = create_scan_job(
                environment=DnsTrustDomain.ENV_LAB,
                host_ids=host_ids,
                resolver=task.resolver,
                timeout=task.timeout_seconds,
                concurrency=task.concurrency,
                requested_by=task.submitter,
                auto_start=False,
            )
            run_scan_job_sync(job.id)
            job.refresh_from_db()
            if job.status != DnsBatchScanJob.STATUS_COMPLETED:
                raise RuntimeError("内部扫描任务 %s 失败: %s" % (job.id, (job.last_error or "未知错误")[:300]))
            results = {item.host_id: item for item in DnsBatchScanResult.objects.filter(job=job)}
            for host_id, result in results.items():
                row = row_by_host_id.get(host_id)
                if row is None:
                    continue
                row.status = result.status
                row.severity = result.severity or ""
                row.suspicious_count = result.suspicious_count or 0
                row.summary_message = result.summary_message or ""
                row.rcode = result.rcode or ""
                row.error_kind = result.error_kind or ""
                row.latency_ms = result.latency_ms
                row.risk_types_text = result.risk_types_text or "[]"
                row.evidence_text = result.evidence_text or "{}"
                row.save(
                    update_fields=[
                        "status",
                        "severity",
                        "suspicious_count",
                        "summary_message",
                        "rcode",
                        "error_kind",
                        "latency_ms",
                        "risk_types_text",
                        "evidence_text",
                        "update_time",
                    ]
                )
        finally:
            if job is not None:
                DnsObservationSnapshot.objects.filter(scan_job_id=job.id).delete()
            if temp_host_ids:
                DnsObservationSnapshot.objects.filter(host_id__in=temp_host_ids).delete()
            if job is not None:
                DnsBatchScanResult.objects.filter(job=job).delete()
                job.delete()
            if temp_host_ids:
                DnsTrustHost.objects.filter(id__in=temp_host_ids).delete()
            if temp_domain_ids:
                DnsTrustDomain.objects.filter(id__in=temp_domain_ids).delete()
        processed += len(chunk)
        IntelScanTask.objects.filter(pk=task.id).update(
            processed_domains=processed,
            summary_message="执行中: %s/%s 个域名" % (processed, len(domain_names)),
        )
    status_counts = {
        item["status"]: item["c"]
        for item in task.domains.order_by().values("status").annotate(c=Count("id"))
    }
    task.success_domains = status_counts.get(IntelScanTaskDomain.STATUS_NORMAL, 0)
    task.suspicious_domains = status_counts.get(IntelScanTaskDomain.STATUS_SUSPICIOUS, 0)
    task.error_domains = status_counts.get(IntelScanTaskDomain.STATUS_ERROR, 0)
    task.processed_domains = len(domain_names)
    task.status = IntelScanTask.STATUS_COMPLETED
    task.summary_message = "已完成: %s 个域名 / %s 个检测对象" % (len(domain_names), task.domains.count())
    task.finished_at = timezone.now()
    task.save(
        update_fields=[
            "success_domains",
            "suspicious_domains",
            "error_domains",
            "processed_domains",
            "status",
            "summary_message",
            "finished_at",
            "update_time",
        ]
    )


def serialize_intel_scan_task(task):
    total_targets = task.domains.count()
    processed_targets = task.domains.exclude(status=IntelScanTaskDomain.STATUS_PENDING).count()
    progress = round(processed_targets * 100.0 / total_targets) if total_targets else 0
    return {
        "id": task.id,
        "status": task.status,
        "submitter": task.submitter.username if task.submitter_id else "",
        "resolver": task.resolver,
        "timeoutSeconds": task.timeout_seconds,
        "concurrency": task.concurrency,
        "totalDomains": task.total_domains,
        "processedDomains": task.processed_domains,
        "successDomains": task.success_domains,
        "suspiciousDomains": task.suspicious_domains,
        "errorDomains": task.error_domains,
        "totalTargets": total_targets,
        "processedTargets": processed_targets,
        "progressPercent": progress,
        "summaryMessage": task.summary_message,
        "lastError": task.last_error,
        "resultsPath": "api/netprobe/dns-trust/intel/scan-tasks/%s/results" % task.id,
        "createdAt": _iso(task.create_time),
        "startedAt": _iso(task.started_at),
        "finishedAt": _iso(task.finished_at),
    }


def serialize_intel_scan_result(row):
    return {
        "id": row.id,
        "domain": row.domain,
        "fqdn": row.fqdn,
        "status": row.status,
        "severity": row.severity,
        "suspiciousCount": row.suspicious_count,
        "summaryMessage": row.summary_message,
        "rcode": row.rcode,
        "errorKind": row.error_kind,
        "latencyMs": row.latency_ms,
        "riskTypes": IntelScanTaskDomain.loads(row.risk_types_text, []),
        "evidence": IntelScanTaskDomain.loads(row.evidence_text, {}),
        "updatedAt": _iso(row.update_time),
    }


def list_intel_scan_task_results(task, status="", keyword="", fqdn="", page=1, page_size=50):
    page = max(int(page or 1), 1)
    page_size = min(max(int(page_size or 50), 1), 500)
    queryset = task.domains.order_by("-suspicious_count", "id")
    if status:
        queryset = queryset.filter(status=status)
    fqdn_value = str(fqdn or "").strip().lower().rstrip(".")
    if fqdn_value:
        queryset = queryset.filter(fqdn__iexact=fqdn_value)
    if keyword:
        queryset = queryset.filter(Q(fqdn__icontains=keyword) | Q(domain__icontains=keyword))
    total = queryset.count()
    offset = (page - 1) * page_size
    rows = [serialize_intel_scan_result(item) for item in queryset[offset : offset + page_size]]
    return {
        "task": serialize_intel_scan_task(task),
        "results": rows,
        "total": total,
        "page": page,
        "pageSize": page_size,
        "totalPages": (total + page_size - 1) // page_size if total else 0,
    }
