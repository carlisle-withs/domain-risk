import json
import os
import shutil
import subprocess
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

from django.conf import settings
from django.template.loader import render_to_string
from django.utils import timezone

from dnsrisk.models import DnsBatchScanJob, DnsBatchScanResult
from dnsrisk.services import (
    OWNERSHIP_METHOD_CATALOG,
    RISK_ORDER,
    RISK_SEVERITY,
    get_highest_confidence_tier,
    get_method_code_by_risk,
    get_risk_confidence_label,
    get_scan_job,
)


DEFAULT_REPORT_TEMPLATE = "dnsrisk/reports/scan_job_report.html"
DEFAULT_DEMO_REPORT_TEMPLATE = "dnsrisk/reports/demo_run_report.html"
DEFAULT_REPORT_SCRIPT_PATH = Path(__file__).resolve().parent / "scripts" / "render_scan_job_report_pdf.mjs"
DEFAULT_REPORT_TIMEOUT_SECONDS = 90
DEFAULT_RISK_SAMPLE_LIMIT = 20

SEVERITY_LABELS = {
    "critical": "严重",
    "high": "高危",
    "medium": "中危",
    "low": "低危",
}

CONFIDENCE_LABELS = {
    "high_confidence": "高置信异常",
    "review_required": "需复核异常",
}

METHOD_LABELS = {item["code"]: item["label"] for item in OWNERSHIP_METHOD_CATALOG}

RISK_REPORT_META = {
    "unreach": {
        "title": "根服务器网络不可达",
        "description": "解析请求超时或链路不可达，目标 DNS 服务当前不可访问。",
        "recommendation": "检查权威服务健康、网络连通性和防火墙策略，恢复可达后重扫确认。",
    },
    "no_service": {
        "title": "根服务器服务不可用",
        "description": "DNS 返回 SERVFAIL，通常表示上游权威异常或解析服务状态不稳定。",
        "recommendation": "排查权威解析日志、上游转发配置和服务进程状态，修复后复测。",
    },
    "refused": {
        "title": "顶级域服务器拒绝服务",
        "description": "目标服务拒绝响应查询，可能是 ACL 策略或权威配置异常。",
        "recommendation": "核对 ACL 和授权策略，确认合法查询来源可被正常处理。",
    },
    "empty_answer": {
        "title": "顶级域服务器空应答",
        "description": "返回 NOERROR 但 ANSWER 为空，记录可见性与基线不一致。",
        "recommendation": "核查目标记录发布状态和权威区配置，确认是否发生误删或发布漂移。",
    },
    "record_deletion": {
        "title": "顶级域服务器删除主域名",
        "description": "基线应存在的关键记录缺失，或直接返回 NXDOMAIN。",
        "recommendation": "对照变更记录回滚异常发布，补齐关键记录后执行复核扫描。",
    },
    "resolution_path_anomaly": {
        "title": "解析路径异常",
        "description": "Root/TLD/Auth 逐跳解析路径出现关键失败，或终端 NS/Glue/Auth IP 与可信基线不一致。",
        "recommendation": "核查注册局委派、TLD Glue、权威 NS 地址和最近变更，确认解析链是否被异常改写。",
    },
    "latency_distribution_anomaly": {
        "title": "延迟分布异常",
        "description": "终端权威 NS/Auth IP 的 DNS 查询延迟分布相对历史正常基线显著恶化。",
        "recommendation": "核查权威服务负载、网络链路质量和解析服务变更，结合多次复测确认是否持续异常。",
    },
    "route_path_anomaly": {
        "title": "路由路径异常",
        "description": "到终端权威 NS/Auth IP 的路由可达性、跳数或路径指纹相对历史正常基线发生异常变化。",
        "recommendation": "排查权威服务网络路由、防火墙、运营商路径和 Anycast 调度变化。",
    },
    "ns_ip_hijack": {
        "title": "重要域服务器篡改NS地址",
        "description": "NS 对应 Glue IP 与可信基线不一致，存在解析链路被劫持风险。",
        "recommendation": "核对注册局委派和 Glue 配置，确认 NS 地址归属与发布链路完整。",
    },
    "ns_name_hijack": {
        "title": "NS 变更（待确认）",
        "description": "权威 NS 名称与可信基线不一致，常见于域名更换 DNS 服务商，也可能是 NS 被篡改。",
        "recommendation": "先向域名负责人确认是否为预期变更：是则刷新基线；否则核查域名委派并恢复可信 NS 配置。",
    },
    "resolver_divergence": {
        "title": "跨解析器结果差异",
        "description": "多解析器返回结果不收敛，可能存在区域污染、缓存漂移或运营分叉。",
        "recommendation": "对比多地解析链路和权威应答，排查缓存、污染和转发策略异常。",
    },
}


class DnsRiskReportDependencyUnavailable(RuntimeError):
    pass


class DnsRiskReportContextBuildError(RuntimeError):
    pass


def _severity_label(value):
    return SEVERITY_LABELS.get(str(value or "").lower(), "未知")


def _confidence_label_for_row(row):
    tier = row.evidence.get("confidenceTier") or get_highest_confidence_tier(row.risk_types)
    return CONFIDENCE_LABELS.get(tier, "")


def _confidence_tier_for_row(row):
    return row.evidence.get("confidenceTier") or get_highest_confidence_tier(row.risk_types)


def _risk_sort_key(risk_type):
    try:
        return (0, RISK_ORDER.index(risk_type))
    except ValueError:
        return (1, risk_type)


def _risk_meta(risk_type):
    base = RISK_REPORT_META.get(risk_type, {})
    severity = RISK_SEVERITY.get(risk_type, "")
    method_code = get_method_code_by_risk(risk_type)
    return {
        "riskType": risk_type,
        "title": base.get("title") or risk_type,
        "description": base.get("description") or "未配置该风险类型的说明。",
        "recommendation": base.get("recommendation") or "请结合业务和解析链路进行人工复核。",
        "severity": severity,
        "severityLabel": _severity_label(severity),
        "confidenceLabel": get_risk_confidence_label(risk_type),
        "methodCode": method_code,
        "methodLabel": METHOD_LABELS.get(method_code, method_code or "--"),
    }


def _appendix_suspicious_row(row):
    host_fqdn = (row.host.fqdn if row.host_id and row.host else "") or str(row.evidence.get("fqdn") or "")
    return {
        "hostFqdn": host_fqdn,
        "riskTypes": list(row.risk_types or []),
        "severity": row.severity or "",
        "severityLabel": _severity_label(row.severity),
        "confidenceLabel": _confidence_label_for_row(row),
        "rcode": row.rcode or "",
        "error_kind": row.error_kind or "",
        "summary_message": row.summary_message or "",
        "snapshotId": row.snapshot_id,
    }


def _appendix_error_row(row):
    host_fqdn = (row.host.fqdn if row.host_id and row.host else "") or str(row.evidence.get("fqdn") or "")
    return {
        "hostFqdn": host_fqdn,
        "rcode": row.rcode or "",
        "error_kind": row.error_kind or "",
        "summary_message": row.summary_message or "",
        "snapshotId": row.snapshot_id,
    }


def build_scan_job_report_context(job_id, sample_limit=DEFAULT_RISK_SAMPLE_LIMIT):
    try:
        job = get_scan_job(job_id)
    except ValueError:
        raise
    except Exception as exc:
        raise DnsRiskReportContextBuildError("报告上下文构建失败: %s" % exc)
    return _build_scan_job_report_context_from_job(job, sample_limit)


def _build_scan_job_report_context_from_job(job, sample_limit=DEFAULT_RISK_SAMPLE_LIMIT):
    try:
        sample_limit = max(1, int(sample_limit or DEFAULT_RISK_SAMPLE_LIMIT))
        rows = list(
            DnsBatchScanResult.objects.select_related("host")
            .filter(job=job)
            .order_by("-suspicious_count", "-id")
        )

        suspicious_rows = [row for row in rows if row.status == DnsBatchScanResult.STATUS_SUSPICIOUS]
        error_rows = [row for row in rows if row.status == DnsBatchScanResult.STATUS_ERROR]

        risk_counter = Counter()
        severity_counter = Counter()
        confidence_counter = Counter()
        risk_samples = defaultdict(list)
        suspicious_details = []

        for row in suspicious_rows:
            item = _appendix_suspicious_row(row)
            suspicious_details.append(item)
            if row.severity:
                severity_counter.update([row.severity])
            confidence_tier = _confidence_tier_for_row(row)
            if confidence_tier:
                confidence_counter.update([confidence_tier])
            for risk_type in sorted(set(row.risk_types or []), key=_risk_sort_key):
                risk_counter.update([risk_type])
                if len(risk_samples[risk_type]) < sample_limit:
                    risk_samples[risk_type].append(item)

        risk_types_sorted = [risk for risk, _count in sorted(risk_counter.items(), key=lambda x: _risk_sort_key(x[0]))]
        risk_overview = []
        risk_groups = []
        for risk_type in risk_types_sorted:
            meta = _risk_meta(risk_type)
            risk_overview.append(
                {
                    "riskType": risk_type,
                    "title": meta["title"],
                    "count": int(risk_counter.get(risk_type, 0)),
                    "severity": meta["severity"],
                    "severityLabel": meta["severityLabel"],
                    "methodCode": meta["methodCode"],
                    "methodLabel": meta["methodLabel"],
                    "confidenceLabel": meta["confidenceLabel"],
                    "description": meta["description"],
                }
            )
            risk_groups.append(
                {
                    "riskType": risk_type,
                    "title": meta["title"],
                    "count": int(risk_counter.get(risk_type, 0)),
                    "description": meta["description"],
                    "recommendation": meta["recommendation"],
                    "samples": risk_samples[risk_type],
                }
            )

        severity_distribution = [
            {"severity": key, "label": _severity_label(key), "count": int(value)}
            for key, value in sorted(severity_counter.items(), key=lambda x: (-x[1], x[0]))
        ]
        confidence_distribution = [
            {"tier": key, "label": CONFIDENCE_LABELS.get(key, key), "count": int(value)}
            for key, value in sorted(confidence_counter.items(), key=lambda x: (-x[1], x[0]))
        ]
        risk_distribution = [
            {
                "riskType": key,
                "title": _risk_meta(key)["title"],
                "count": int(value),
            }
            for key, value in sorted(risk_counter.items(), key=lambda x: _risk_sort_key(x[0]))
        ]

        total_hosts = int(job.total_hosts or len(rows))
        normal_hosts = int(job.success_hosts or max(total_hosts - len(suspicious_rows) - len(error_rows), 0))
        suspicious_hosts = int(job.suspicious_hosts or len(suspicious_rows))
        error_hosts = int(job.error_hosts or len(error_rows))

        return {
            "title": "DNS 风险检测报告",
            "generatedAt": timezone.now(),
            "job": {
                "id": job.id,
                "environment": job.environment,
                "resolver": job.resolver_ip,
                "startedAt": job.started_at,
                "finishedAt": job.finished_at,
                "createdAt": job.create_time,
                "updatedAt": job.update_time,
                "status": job.status,
            },
            "summary": {
                "totalHosts": total_hosts,
                "normalHosts": normal_hosts,
                "suspiciousHosts": suspicious_hosts,
                "errorHosts": error_hosts,
            },
            "riskOverview": risk_overview,
            "riskGroups": risk_groups,
            "riskDistribution": risk_distribution,
            "severityDistribution": severity_distribution,
            "confidenceDistribution": confidence_distribution,
            "suspiciousDetails": suspicious_details,
            "errorDetails": [_appendix_error_row(row) for row in error_rows],
            "hasSuspicious": bool(suspicious_details),
            "hasErrors": bool(error_rows),
            "sampleLimit": sample_limit,
        }
    except Exception as exc:
        raise DnsRiskReportContextBuildError("报告上下文构建失败: %s" % exc)


def build_demo_run_report_context(run_id):
    try:
        from dnslab.demo import build_demo_run_payload, get_demo_run

        run = get_demo_run(run_id)
        payload = build_demo_run_payload(run)
    except ValueError:
        raise
    except Exception as exc:
        raise DnsRiskReportContextBuildError("演示报告上下文构建失败: %s" % exc)

    risk_rows = []
    detected_count = 0
    pending_count = 0
    for item in payload.get("riskTimeline") or []:
        if item.get("status") == "detected":
            detected_count += 1
        else:
            pending_count += 1
        risk_rows.append(
            {
                "riskType": item["riskType"],
                "label": item["label"],
                "plannedAt": item.get("plannedAt"),
                "constructedAt": item.get("constructedAt"),
                "firstDetectedAt": item.get("firstDetectedAt"),
                "detectionLagSeconds": item.get("detectionLagSeconds"),
                "firstDetectedHost": item.get("firstDetectedHost") or "--",
                "firstDetectedJobId": item.get("firstDetectedJobId"),
                "status": item.get("status"),
                "hostDetails": item.get("hostDetails") or [],
            }
        )
    return {
        "title": "DNS 靶场动态演示报告",
        "generatedAt": timezone.now(),
        "run": payload,
        "summary": {
            "totalHosts": payload.get("hostCount") or 0,
            "normalHosts": payload.get("normalHostCount") or 0,
            "abnormalHostsPerRisk": payload.get("abnormalHostsPerRisk") or 0,
            "riskTypeCount": len(risk_rows),
            "detectedRiskCount": detected_count,
            "pendingRiskCount": pending_count,
        },
        "riskRows": risk_rows,
        "eventTimeline": payload.get("eventTimeline") or [],
        "latestJob": payload.get("latestJob"),
    }

    try:
        sample_limit = max(1, int(sample_limit or DEFAULT_RISK_SAMPLE_LIMIT))
        rows = list(
            DnsBatchScanResult.objects.select_related("host")
            .filter(job=job)
            .order_by("-suspicious_count", "-id")
        )

        suspicious_rows = [row for row in rows if row.status == DnsBatchScanResult.STATUS_SUSPICIOUS]
        error_rows = [row for row in rows if row.status == DnsBatchScanResult.STATUS_ERROR]

        risk_counter = Counter()
        severity_counter = Counter()
        confidence_counter = Counter()
        risk_samples = defaultdict(list)
        suspicious_details = []

        for row in suspicious_rows:
            item = _appendix_suspicious_row(row)
            suspicious_details.append(item)
            if row.severity:
                severity_counter.update([row.severity])
            confidence_tier = _confidence_tier_for_row(row)
            if confidence_tier:
                confidence_counter.update([confidence_tier])
            for risk_type in sorted(set(row.risk_types or []), key=_risk_sort_key):
                risk_counter.update([risk_type])
                if len(risk_samples[risk_type]) < sample_limit:
                    risk_samples[risk_type].append(item)

        risk_types_sorted = [risk for risk, _count in sorted(risk_counter.items(), key=lambda x: _risk_sort_key(x[0]))]
        risk_overview = []
        risk_groups = []
        for risk_type in risk_types_sorted:
            meta = _risk_meta(risk_type)
            risk_overview.append(
                {
                    "riskType": risk_type,
                    "title": meta["title"],
                    "count": int(risk_counter.get(risk_type, 0)),
                    "severity": meta["severity"],
                    "severityLabel": meta["severityLabel"],
                    "methodCode": meta["methodCode"],
                    "methodLabel": meta["methodLabel"],
                    "confidenceLabel": meta["confidenceLabel"],
                    "description": meta["description"],
                }
            )
            risk_groups.append(
                {
                    "riskType": risk_type,
                    "title": meta["title"],
                    "count": int(risk_counter.get(risk_type, 0)),
                    "description": meta["description"],
                    "recommendation": meta["recommendation"],
                    "samples": risk_samples[risk_type],
                }
            )

        severity_distribution = [
            {"severity": key, "label": _severity_label(key), "count": int(value)}
            for key, value in sorted(severity_counter.items(), key=lambda x: (-x[1], x[0]))
        ]
        confidence_distribution = [
            {"tier": key, "label": CONFIDENCE_LABELS.get(key, key), "count": int(value)}
            for key, value in sorted(confidence_counter.items(), key=lambda x: (-x[1], x[0]))
        ]
        risk_distribution = [
            {
                "riskType": key,
                "title": _risk_meta(key)["title"],
                "count": int(value),
            }
            for key, value in sorted(risk_counter.items(), key=lambda x: _risk_sort_key(x[0]))
        ]

        total_hosts = int(job.total_hosts or len(rows))
        normal_hosts = int(job.success_hosts or max(total_hosts - len(suspicious_rows) - len(error_rows), 0))
        suspicious_hosts = int(job.suspicious_hosts or len(suspicious_rows))
        error_hosts = int(job.error_hosts or len(error_rows))

        return {
            "title": "DNS 风险检测报告",
            "generatedAt": timezone.now(),
            "job": {
                "id": job.id,
                "environment": job.environment,
                "resolver": job.resolver_ip,
                "startedAt": job.started_at,
                "finishedAt": job.finished_at,
                "createdAt": job.create_time,
                "updatedAt": job.update_time,
                "status": job.status,
            },
            "summary": {
                "totalHosts": total_hosts,
                "normalHosts": normal_hosts,
                "suspiciousHosts": suspicious_hosts,
                "errorHosts": error_hosts,
            },
            "riskOverview": risk_overview,
            "riskGroups": risk_groups,
            "riskDistribution": risk_distribution,
            "severityDistribution": severity_distribution,
            "confidenceDistribution": confidence_distribution,
            "suspiciousDetails": suspicious_details,
            "errorDetails": [_appendix_error_row(row) for row in error_rows],
            "hasSuspicious": bool(suspicious_details),
            "hasErrors": bool(error_rows),
            "sampleLimit": sample_limit,
        }
    except Exception as exc:
        raise DnsRiskReportContextBuildError("报告上下文构建失败: %s" % exc)


def _resolve_report_runtime():
    node_bin = str(getattr(settings, "DNSRISK_REPORT_NODE_BIN", "") or "").strip()
    script_path_setting = str(getattr(settings, "DNSRISK_REPORT_PLAYWRIGHT_SCRIPT", "") or "").strip()
    timeout_seconds = int(getattr(settings, "DNSRISK_REPORT_RENDER_TIMEOUT_SECONDS", DEFAULT_REPORT_TIMEOUT_SECONDS) or DEFAULT_REPORT_TIMEOUT_SECONDS)
    template_name = str(getattr(settings, "DNSRISK_REPORT_TEMPLATE", DEFAULT_REPORT_TEMPLATE) or DEFAULT_REPORT_TEMPLATE).strip()
    node_modules_dir = str(getattr(settings, "DNSRISK_REPORT_NODE_MODULES", "") or "").strip()
    if not node_modules_dir and settings.DEBUG:
        node_modules_dir = str((Path(settings.BASE_DIR).parent / "frontend" / "node_modules").resolve())

    if not node_bin:
        if settings.DEBUG:
            node_bin = "node"
        else:
            raise DnsRiskReportDependencyUnavailable("报告渲染依赖不可用: 未配置 DNSRISK_REPORT_NODE_BIN")
    if not script_path_setting:
        if settings.DEBUG:
            script_path = DEFAULT_REPORT_SCRIPT_PATH
        else:
            raise DnsRiskReportDependencyUnavailable("报告渲染依赖不可用: 未配置 DNSRISK_REPORT_PLAYWRIGHT_SCRIPT")
    else:
        candidate = Path(script_path_setting)
        if not candidate.is_absolute():
            candidate = Path(settings.BASE_DIR) / candidate
        script_path = candidate

    if not script_path.exists():
        raise DnsRiskReportDependencyUnavailable("报告渲染依赖不可用: Playwright 脚本不存在")
    if not Path(node_bin).exists() and shutil.which(node_bin) is None:
        raise DnsRiskReportDependencyUnavailable("报告渲染依赖不可用: Node 运行时不存在")

    return {
        "nodeBin": node_bin,
        "scriptPath": script_path,
        "timeoutSeconds": max(10, timeout_seconds),
        "templateName": template_name,
        "nodeModulesDir": node_modules_dir,
    }


def render_scan_job_report_pdf(context):
    runtime = _resolve_report_runtime()
    html = render_to_string(runtime["templateName"], context)
    with tempfile.TemporaryDirectory(prefix="dnsrisk-report-") as temp_dir:
        temp_path = Path(temp_dir)
        html_path = temp_path / "report.html"
        pdf_path = temp_path / "report.pdf"
        html_path.write_text(html, encoding="utf-8")

        try:
            completed = subprocess.run(
                [
                    runtime["nodeBin"],
                    str(runtime["scriptPath"]),
                    "--input",
                    str(html_path),
                    "--output",
                    str(pdf_path),
                ],
                cwd=str(settings.BASE_DIR),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=runtime["timeoutSeconds"],
                env={
                    **os.environ,
                    **({"DNSRISK_REPORT_NODE_MODULES": runtime["nodeModulesDir"]} if runtime["nodeModulesDir"] else {}),
                },
            )
        except FileNotFoundError:
            raise DnsRiskReportDependencyUnavailable("报告渲染依赖不可用: Node 执行失败")
        except subprocess.TimeoutExpired:
            raise DnsRiskReportDependencyUnavailable("报告渲染依赖不可用: Playwright 渲染超时")

        if completed.returncode != 0:
            stderr = (completed.stderr or completed.stdout or "").strip()
            try:
                return render_scan_job_report_pdf_with_reportlab(context)
            except Exception:
                raise DnsRiskReportDependencyUnavailable("报告渲染依赖不可用: %s" % (stderr[:200] or "Playwright 渲染失败"))
        if not pdf_path.exists() or pdf_path.stat().st_size <= 0:
            raise DnsRiskReportDependencyUnavailable("报告渲染依赖不可用: 生成 PDF 为空")
        return pdf_path.read_bytes()


def _reportlab_line_items(context):
    rows = []
    rows.append("DNS 风险检测报告")
    rows.append("任务 #%s | 环境 %s | 解析器 %s" % (context["job"]["id"], context["job"]["environment"], context["job"]["resolver"]))
    rows.append("开始 %s | 结束 %s | 生成 %s" % (
        context["job"]["startedAt"] or "--",
        context["job"]["finishedAt"] or "--",
        context["generatedAt"].strftime("%Y-%m-%d %H:%M:%S"),
    ))
    rows.append("")
    rows.append("扫描摘要")
    rows.append(
        "总主机 %s, 正常 %s, 异常 %s, 错误 %s"
        % (
            context["summary"]["totalHosts"],
            context["summary"]["normalHosts"],
            context["summary"]["suspiciousHosts"],
            context["summary"]["errorHosts"],
        )
    )
    rows.append("")
    rows.append("风险总览")
    if context["riskOverview"]:
        for item in context["riskOverview"]:
            rows.append(
                "%s (%s) | 数量 %s | 级别 %s | 方法 %s | %s"
                % (
                    item["title"],
                    item["riskType"],
                    item["count"],
                    item["severityLabel"],
                    item["methodLabel"],
                    item["confidenceLabel"] or "--",
                )
            )
            rows.append("说明: %s" % item["description"])
    else:
        rows.append("未发现异常主机")
    rows.append("")
    rows.append("风险明细")
    if context["riskGroups"]:
        for group in context["riskGroups"]:
            rows.append("%s (%s) | 数量 %s" % (group["title"], group["riskType"], group["count"]))
            rows.append("说明: %s" % group["description"])
            rows.append("建议: %s" % group["recommendation"])
            for sample in group["samples"]:
                rows.append(
                    "样本 %s | %s | %s | %s | %s"
                    % (
                        sample["hostFqdn"],
                        sample["severity"] or "--",
                        sample["confidenceLabel"] or "--",
                        sample["rcode"] or "--",
                        sample["summary_message"] or "--",
                    )
                )
            rows.append("")
    else:
        rows.append("未发现异常主机")
    rows.append("")
    rows.append("附录A 异常主机明细")
    if context["suspiciousDetails"]:
        for row in context["suspiciousDetails"]:
            rows.append(
                "%s | %s | %s | %s | %s | %s | %s"
                % (
                    row["hostFqdn"],
                    ",".join(row["riskTypes"]),
                    row["severity"] or "--",
                    row["confidenceLabel"] or "--",
                    row["rcode"] or "--",
                    row["error_kind"] or "--",
                    row["summary_message"] or "--",
                )
            )
    else:
        rows.append("未发现异常主机")
    if context["errorDetails"]:
        rows.append("")
        rows.append("附录B 错误主机明细")
        for row in context["errorDetails"]:
            rows.append(
                "%s | %s | %s | %s"
                % (
                    row["hostFqdn"],
                    row["rcode"] or "--",
                    row["error_kind"] or "--",
                    row["summary_message"] or "--",
                )
            )
    return rows


def render_scan_job_report_pdf_with_reportlab(context):
    try:
        from io import BytesIO
        from reportlab.lib.pagesizes import A4
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.cidfonts import UnicodeCIDFont
        from reportlab.pdfgen import canvas
    except Exception as exc:
        raise DnsRiskReportDependencyUnavailable("报告渲染依赖不可用: %s" % exc)

    buffer = BytesIO()
    pdf = canvas.Canvas(buffer, pagesize=A4)
    pdfmetrics.registerFont(UnicodeCIDFont("STSong-Light"))
    pdf.setFont("STSong-Light", 10)

    width, height = A4
    left = 36
    top = height - 36
    line_height = 14
    y = top

    for line in _reportlab_line_items(context):
        current = str(line or "")
        wrapped = [current[index : index + 70] for index in range(0, max(len(current), 1), 70)] or [""]
        for item in wrapped:
            if y < 36:
                pdf.showPage()
                pdf.setFont("STSong-Light", 10)
                y = top
            pdf.drawString(left, y, item)
            y -= line_height

    pdf.save()
    return buffer.getvalue()


def build_scan_job_risk_report_pdf(job_id, sample_limit=DEFAULT_RISK_SAMPLE_LIMIT):
    context = build_scan_job_report_context(job_id=job_id, sample_limit=sample_limit)
    return render_scan_job_report_pdf(context)


def _render_report_pdf_with_template(context, template_name):
    runtime = _resolve_report_runtime()
    runtime["templateName"] = template_name
    html = render_to_string(runtime["templateName"], context)
    with tempfile.TemporaryDirectory(prefix="dnsrisk-report-") as temp_dir:
        temp_path = Path(temp_dir)
        html_path = temp_path / "report.html"
        pdf_path = temp_path / "report.pdf"
        html_path.write_text(html, encoding="utf-8")

        try:
            completed = subprocess.run(
                [
                    runtime["nodeBin"],
                    str(runtime["scriptPath"]),
                    "--input",
                    str(html_path),
                    "--output",
                    str(pdf_path),
                ],
                cwd=str(settings.BASE_DIR),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=runtime["timeoutSeconds"],
                env={
                    **os.environ,
                    **({"DNSRISK_REPORT_NODE_MODULES": runtime["nodeModulesDir"]} if runtime["nodeModulesDir"] else {}),
                },
            )
        except FileNotFoundError:
            raise DnsRiskReportDependencyUnavailable("报告渲染依赖不可用: Node 执行失败")
        except subprocess.TimeoutExpired:
            raise DnsRiskReportDependencyUnavailable("报告渲染依赖不可用: Playwright 渲染超时")

        if completed.returncode != 0:
            raise DnsRiskReportDependencyUnavailable("报告渲染依赖不可用: %s" % ((completed.stderr or completed.stdout or "").strip()[:200] or "Playwright 渲染失败"))
        if not pdf_path.exists() or pdf_path.stat().st_size <= 0:
            raise DnsRiskReportDependencyUnavailable("报告渲染依赖不可用: 生成 PDF 为空")
        return pdf_path.read_bytes()


def _demo_report_line_items(context):
    rows = []
    run = context["run"]
    rows.append("DNS 靶场动态演示报告")
    rows.append("演示 #%s | seed %s" % (run["id"], run["seed"]))
    rows.append(
        "开始 %s | 窗口 %s ~ %s | 生成 %s"
        % (
            run.get("startedAt") or "--",
            run.get("windowStartAt") or "--",
            run.get("windowEndAt") or "--",
            context["generatedAt"].strftime("%Y-%m-%d %H:%M:%S"),
        )
    )
    rows.append("")
    rows.append(
        "主机总数 %s | normal %s | 每类异常 %s | 已发现风险 %s | 待发现风险 %s"
        % (
            context["summary"]["totalHosts"],
            context["summary"]["normalHosts"],
            context["summary"]["abnormalHostsPerRisk"],
            context["summary"]["detectedRiskCount"],
            context["summary"]["pendingRiskCount"],
        )
    )
    rows.append("")
    rows.append("风险时间线")
    for row in context["riskRows"]:
        rows.append(
            "%s (%s) | 计划 %s | 构建 %s | 首次检测 %s | 耗时 %s"
            % (
                row["label"],
                row["riskType"],
                row["plannedAt"] or "--",
                row["constructedAt"] or "--",
                row["firstDetectedAt"] or "--",
                ("%ss" % row["detectionLagSeconds"]) if row["detectionLagSeconds"] is not None else "--",
            )
        )
        rows.append("首个命中主机: %s | 任务: %s" % (row["firstDetectedHost"], row["firstDetectedJobId"] or "--"))
        for host_item in row["hostDetails"]:
            rows.append(
                "  - %s | %s | 构建 %s | 检测 %s | %s"
                % (
                    host_item["fqdn"],
                    host_item["status"],
                    host_item.get("constructedAt") or "--",
                    host_item.get("firstDetectedAt") or "--",
                    host_item.get("summary") or "--",
                )
            )
    latest_job = context.get("latestJob")
    if latest_job:
        rows.append("")
        rows.append(
            "最新监控任务 #%s | 状态 %s | 正常 %s | 异常 %s | 错误 %s"
            % (
                latest_job["id"],
                latest_job["status"],
                latest_job["successHosts"],
                latest_job["suspiciousHosts"],
                latest_job["errorHosts"],
            )
        )
    return rows


def render_demo_run_report_pdf_with_reportlab(context):
    try:
        from io import BytesIO
        from reportlab.lib.pagesizes import A4
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.cidfonts import UnicodeCIDFont
        from reportlab.pdfgen import canvas
    except Exception as exc:
        raise DnsRiskReportDependencyUnavailable("报告渲染依赖不可用: %s" % exc)

    buffer = BytesIO()
    pdf = canvas.Canvas(buffer, pagesize=A4)
    pdfmetrics.registerFont(UnicodeCIDFont("STSong-Light"))
    pdf.setFont("STSong-Light", 10)
    width, height = A4
    left = 36
    top = height - 36
    line_height = 14
    y = top
    for line in _demo_report_line_items(context):
        current = str(line or "")
        wrapped = [current[index : index + 70] for index in range(0, max(len(current), 1), 70)] or [""]
        for item in wrapped:
            if y < 36:
                pdf.showPage()
                pdf.setFont("STSong-Light", 10)
                y = top
            pdf.drawString(left, y, item)
            y -= line_height
    pdf.save()
    return buffer.getvalue()


def build_demo_run_risk_report_pdf(run_id):
    context = build_demo_run_report_context(run_id)
    try:
        return _render_report_pdf_with_template(context, DEFAULT_DEMO_REPORT_TEMPLATE)
    except DnsRiskReportDependencyUnavailable:
        return render_demo_run_report_pdf_with_reportlab(context)
