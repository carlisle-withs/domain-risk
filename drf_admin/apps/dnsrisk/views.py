from django.db.models import Count
from django.http import HttpResponse
from django.utils.dateparse import parse_datetime
from rest_framework import status
from rest_framework.exceptions import APIException, NotFound, ValidationError
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_jwt.authentication import JSONWebTokenAuthentication

from dnsrisk.models import DnsBatchScanJob, DnsTrustCandidateRecord, DnsTrustDomain, DnsTrustHost, DnsTrustRecordBaseline
from dnsrisk.reporting import (
    DnsRiskReportContextBuildError,
    DnsRiskReportDependencyUnavailable,
    build_scan_job_risk_report_pdf,
)
from dnsrisk.set_analysis import build_dns_set_analysis
from dnsrisk.serializers import (
    DnsBatchScanJobCreateSerializer,
    DnsBatchScanJobSerializer,
    DnsBatchScanResultSerializer,
    DnsObservationSnapshotSerializer,
    DnsOwnershipMonitorProfileCreateSerializer,
    DnsOwnershipMonitorProfileSerializer,
    DnsRiskVerdictSerializer,
    DnsTrustBuildJobCreateSerializer,
    DnsTrustBuildJobSerializer,
    DnsTrustCandidateBatchSerializer,
    DnsTrustCandidateDiscoverySerializer,
    DnsTrustBulkReviewSerializer,
    DnsTrustCandidateReviewSerializer,
    DnsTrustCandidateRecordSerializer,
    DnsTrustDomainSerializer,
    DnsTrustHostCreateSerializer,
    DnsTrustHostSerializer,
    DnsTrustManifestImportSerializer,
    DnsTrustRecordBaselineSerializer,
)
from dnsrisk.services import (
    STABLE_BATCH_RISKS,
    bulk_review_host_candidates,
    get_rule_quality_stats,
    submit_risk_feedback,
    create_monitor_profile,
    create_trust_build_job,
    create_scan_job,
    discover_candidate_records,
    get_host_candidate_payload,
    get_ownership_kpi_payload,
    get_scan_job,
    get_trust_build_job,
    import_trust_manifest,
    list_monitor_profiles,
    probe_tld_root_verdict,
    list_trust_build_jobs,
    list_scan_job_results,
    list_scan_jobs,
    review_host_candidates,
    retry_trust_build_job,
)


class BaseDnsTrustAPIView(APIView):
    authentication_classes = (JSONWebTokenAuthentication,)
    permission_classes = (IsAuthenticated,)


class ScanJobNotCompletedError(APIException):
    status_code = status.HTTP_409_CONFLICT
    default_detail = "仅已完成扫描任务支持导出风险报告"


class ScanJobReportDependencyError(APIException):
    status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    default_detail = "报告渲染依赖不可用"


class ScanJobReportBuildError(APIException):
    status_code = status.HTTP_500_INTERNAL_SERVER_ERROR
    default_detail = "报告上下文构建失败"


class DomainListCreateAPIView(BaseDnsTrustAPIView):
    def get(self, request):
        queryset = DnsTrustDomain.objects.annotate(host_count=Count("hosts")).order_by("environment", "domain")
        environment = request.query_params.get("environment", "").strip()
        keyword = request.query_params.get("keyword", "").strip()
        domain_id = request.query_params.get("id", "").strip()
        page = max(int(request.query_params.get("page", 1) or 1), 1)
        page_size = min(max(int(request.query_params.get("page_size", 20) or 20), 1), 5000)
        if domain_id:
            queryset = queryset.filter(id=domain_id)
        if environment:
            queryset = queryset.filter(environment=environment)
        if keyword:
            queryset = queryset.filter(domain__icontains=keyword)
        total = queryset.count()
        offset = (page - 1) * page_size
        paged_queryset = queryset[offset : offset + page_size]
        total_pages = (total + page_size - 1) // page_size if total else 0
        return Response(
            {
                "results": DnsTrustDomainSerializer(paged_queryset, many=True).data,
                "total": total,
                "page": page,
                "pageSize": page_size,
                "totalPages": total_pages,
            }
        )

    def post(self, request):
        serializer = DnsTrustDomainSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        domain = serializer.save()
        return Response(DnsTrustDomainSerializer(domain).data)


class HostListCreateAPIView(BaseDnsTrustAPIView):
    @staticmethod
    def _with_page_counts(hosts):
        host_ids = [host.id for host in hosts]
        if not host_ids:
            return hosts
        baseline_counts = {
            item["host_id"]: item["count"]
            for item in DnsTrustRecordBaseline.objects.filter(host_id__in=host_ids)
            .values("host_id")
            .annotate(count=Count("id"))
        }
        candidate_counts = {
            item["host_id"]: item["count"]
            for item in DnsTrustCandidateRecord.objects.filter(
                host_id__in=host_ids,
                status=DnsTrustCandidateRecord.STATUS_DRAFT,
            )
            .values("host_id")
            .annotate(count=Count("id"))
        }
        for host in hosts:
            host.baseline_count = baseline_counts.get(host.id, 0)
            host.pending_candidate_count = candidate_counts.get(host.id, 0)
        return hosts

    def get(self, request):
        queryset = DnsTrustHost.objects.select_related("domain")
        domain_id = request.query_params.get("domain_id", "").strip()
        environment = request.query_params.get("environment", "").strip()
        keyword = request.query_params.get("keyword", "").strip().lower()
        ids_only = request.query_params.get("ids_only", "").strip().lower() in {"1", "true", "yes"}
        if domain_id:
            queryset = queryset.filter(domain_id=domain_id)
        if environment:
            queryset = queryset.filter(domain__environment=environment)
        if keyword:
            queryset = queryset.filter(fqdn__icontains=keyword)
        queryset = queryset.order_by("domain__environment", "domain__domain", "fqdn")
        if ids_only:
            return Response({"results": [{"id": host_id} for host_id in queryset.values_list("id", flat=True)], "total": queryset.count()})
        total = queryset.count()
        if "page_size" not in request.query_params:
            hosts = list(queryset)
            self._with_page_counts(hosts)
            return Response({"results": DnsTrustHostSerializer(hosts, many=True).data, "total": total})
        page = max(int(request.query_params.get("page", 1) or 1), 1)
        page_size = min(max(int(request.query_params.get("page_size", 20) or 20), 1), 500)
        offset = (page - 1) * page_size
        total_pages = (total + page_size - 1) // page_size if total else 0
        hosts = list(queryset[offset : offset + page_size])
        self._with_page_counts(hosts)
        return Response(
            {
                "results": DnsTrustHostSerializer(hosts, many=True).data,
                "total": total,
                "page": page,
                "pageSize": page_size,
                "totalPages": total_pages,
            }
        )

    def post(self, request):
        serializer = DnsTrustHostCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        host = DnsTrustHost.objects.create(**serializer.validated_data)
        return Response(DnsTrustHostSerializer(host).data)


class HostBaselineAPIView(BaseDnsTrustAPIView):
    def get(self, request, pk):
        host = DnsTrustHost.objects.select_related("domain").filter(pk=pk).first()
        if not host:
            raise ValidationError("可信主机不存在")
        records = host.baseline_records.order_by("section", "rrname", "rrtype", "rrvalue")
        return Response({"host": DnsTrustHostSerializer(host).data, "records": DnsTrustRecordBaselineSerializer(records, many=True).data})


class HostSnapshotsAPIView(BaseDnsTrustAPIView):
    def get(self, request, pk):
        host = DnsTrustHost.objects.filter(pk=pk).first()
        if not host:
            raise ValidationError("可信主机不存在")
        queryset = host.snapshots.prefetch_related("records").order_by("-id")[:20]
        return Response({"hostId": host.id, "results": DnsObservationSnapshotSerializer(queryset, many=True).data})


class HostVerdictsAPIView(BaseDnsTrustAPIView):
    def get(self, request, pk):
        host = DnsTrustHost.objects.filter(pk=pk).first()
        if not host:
            raise ValidationError("可信主机不存在")
        queryset = host.verdicts.select_related("snapshot").filter(risk_type__in=STABLE_BATCH_RISKS).order_by("risk_type")
        return Response({"hostId": host.id, "results": DnsRiskVerdictSerializer(queryset, many=True).data})


class ManifestImportAPIView(BaseDnsTrustAPIView):
    def post(self, request):
        serializer = DnsTrustManifestImportSerializer(data=request.data or {})
        serializer.is_valid(raise_exception=True)
        payload = import_trust_manifest(
            manifest_text=serializer.validated_data["manifest_text"],
            format_code=serializer.validated_data.get("format", "auto"),
            source_label=serializer.validated_data.get("source_label", ""),
            requested_by=request.user,
        )
        return Response(payload)


class CandidateDiscoveryAPIView(BaseDnsTrustAPIView):
    def post(self, request):
        serializer = DnsTrustCandidateDiscoverySerializer(data=request.data or {})
        serializer.is_valid(raise_exception=True)
        payload = discover_candidate_records(
            environment=serializer.validated_data.get("environment", DnsTrustDomain.ENV_PROD),
            domain_ids=serializer.validated_data.get("domain_ids") or [],
            host_ids=serializer.validated_data.get("host_ids") or [],
            resolver=serializer.validated_data.get("resolver", "8.8.8.8"),
            timeout=serializer.validated_data.get("timeout", 3),
            source_label=serializer.validated_data.get("source_label", ""),
            requested_by=request.user,
        )
        return Response(payload)


class HostCandidatesAPIView(BaseDnsTrustAPIView):
    def get(self, request, pk):
        payload = get_host_candidate_payload(pk)
        return Response(
            {
                "host": DnsTrustHostSerializer(payload["host"]).data,
                "batches": [
                    {
                        "batch": DnsTrustCandidateBatchSerializer(batch_payload["batch"]).data
                        if hasattr(batch_payload["batch"], "_meta")
                        else batch_payload["batch"],
                        "records": batch_payload["records"],
                        "removedRecords": batch_payload["removedRecords"],
                    }
                    for batch_payload in payload["batches"]
                ],
            }
        )


class HostApproveAPIView(BaseDnsTrustAPIView):
    def post(self, request, pk):
        serializer = DnsTrustCandidateReviewSerializer(data=request.data or {})
        serializer.is_valid(raise_exception=True)
        payload = review_host_candidates(
            host_id=pk,
            batch_id=serializer.validated_data["batch_id"],
            reviewer=request.user,
            approve=True,
            review_note=serializer.validated_data.get("review_note", ""),
        )
        return Response(payload)


class HostRejectAPIView(BaseDnsTrustAPIView):
    def post(self, request, pk):
        serializer = DnsTrustCandidateReviewSerializer(data=request.data or {})
        serializer.is_valid(raise_exception=True)
        payload = review_host_candidates(
            host_id=pk,
            batch_id=serializer.validated_data["batch_id"],
            reviewer=request.user,
            approve=False,
            review_note=serializer.validated_data.get("review_note", ""),
        )
        return Response(payload)


class HostBulkApproveAPIView(BaseDnsTrustAPIView):
    def post(self, request):
        serializer = DnsTrustBulkReviewSerializer(data=request.data or {})
        serializer.is_valid(raise_exception=True)
        payload = bulk_review_host_candidates(
            batch_id=serializer.validated_data["batch_id"],
            reviewer=request.user,
            approve=True,
            review_note=serializer.validated_data.get("review_note", ""),
            host_ids=serializer.validated_data.get("host_ids") or [],
            domain_ids=serializer.validated_data.get("domain_ids") or [],
        )
        return Response(payload)


class TrustBuildJobListCreateAPIView(BaseDnsTrustAPIView):
    def get(self, request):
        environment = request.query_params.get("environment", "").strip()
        status = request.query_params.get("status", "").strip()
        page = max(int(request.query_params.get("page", 1) or 1), 1)
        page_size = min(max(int(request.query_params.get("page_size", 20) or 20), 1), 200)
        payload = list_trust_build_jobs(environment=environment, status=status, page=page, page_size=page_size)
        return Response(
            {
                **payload,
                "results": DnsTrustBuildJobSerializer(payload["results"], many=True).data,
            }
        )

    def post(self, request):
        serializer = DnsTrustBuildJobCreateSerializer(data=request.data or {})
        serializer.is_valid(raise_exception=True)
        job = create_trust_build_job(
            input_path=serializer.validated_data["input_path"],
            environment=serializer.validated_data.get("environment", DnsTrustDomain.ENV_PROD),
            limit=serializer.validated_data.get("limit"),
            chunk_size=serializer.validated_data.get("chunk_size", 300),
            max_hosts_per_domain=serializer.validated_data.get("max_hosts_per_domain", 3),
            resolver=serializer.validated_data.get("resolver", "223.5.5.5"),
            timeout=serializer.validated_data.get("timeout", 2),
            source_label=serializer.validated_data.get("source_label", ""),
            import_only=serializer.validated_data.get("import_only", False),
            auto_approve=serializer.validated_data.get("auto_approve", True),
            requested_by=request.user,
            auto_start=True,
        )
        return Response(DnsTrustBuildJobSerializer(job).data)


class TrustBuildJobDetailAPIView(BaseDnsTrustAPIView):
    def get(self, request, pk):
        job = get_trust_build_job(pk)
        return Response(DnsTrustBuildJobSerializer(job).data)


class TrustBuildJobRetryAPIView(BaseDnsTrustAPIView):
    def post(self, request, pk):
        job = retry_trust_build_job(pk, requested_by=request.user, auto_start=True)
        return Response(DnsTrustBuildJobSerializer(job).data)


class ScanJobListCreateAPIView(BaseDnsTrustAPIView):
    def get(self, request):
        environment = request.query_params.get("environment", "").strip()
        status = request.query_params.get("status", "").strip()
        page = max(int(request.query_params.get("page", 1) or 1), 1)
        page_size = min(max(int(request.query_params.get("page_size", 20) or 20), 1), 500)
        payload = list_scan_jobs(environment=environment, status=status, page=page, page_size=page_size)
        return Response(
            {
                **payload,
                "results": DnsBatchScanJobSerializer(
                    payload["results"],
                    many=True,
                    context={"omit_filters": True, "omit_summary": True},
                ).data,
            }
        )

    def post(self, request):
        serializer = DnsBatchScanJobCreateSerializer(data=request.data or {})
        serializer.is_valid(raise_exception=True)
        job = create_scan_job(
            environment=serializer.validated_data.get("environment", DnsTrustDomain.ENV_PROD),
            domain_ids=serializer.validated_data.get("domain_ids") or [],
            host_ids=serializer.validated_data.get("host_ids") or [],
            resolver=serializer.validated_data.get("resolver", "8.8.8.8"),
            resolver_pool=serializer.validated_data.get("resolver_pool") or [],
            timeout=serializer.validated_data.get("timeout", 3),
            concurrency=serializer.validated_data.get("concurrency"),
            analysis_mode=serializer.validated_data.get("analysis_mode", DnsBatchScanJob.ANALYSIS_MODE_DEEP),
            route_sample_percent=serializer.validated_data.get("route_sample_percent", 100),
            keyword=serializer.validated_data.get("keyword", ""),
            limit=serializer.validated_data.get("limit"),
            requested_by=request.user,
            auto_start=True,
        )
        return Response(DnsBatchScanJobSerializer(job).data)


class ScanJobDetailAPIView(BaseDnsTrustAPIView):
    def get(self, request, pk):
        job = get_scan_job(pk)
        return Response(DnsBatchScanJobSerializer(job).data)


class ScanJobResultsAPIView(BaseDnsTrustAPIView):
    def get(self, request, pk):
        status = request.query_params.get("status", "").strip()
        keyword = request.query_params.get("keyword", "").strip()
        page = max(int(request.query_params.get("page", 1) or 1), 1)
        page_size = min(max(int(request.query_params.get("page_size", 20) or 20), 1), 500)
        payload = list_scan_job_results(pk, page=page, page_size=page_size, status=status, keyword=keyword)
        return Response(
            {
                "job": DnsBatchScanJobSerializer(payload["job"], context={"compact_filters": True}).data,
                "results": DnsBatchScanResultSerializer(payload["results"], many=True).data,
                "total": payload["total"],
                "page": payload["page"],
                "pageSize": payload["pageSize"],
                "totalPages": payload["totalPages"],
            }
        )


class ScanJobReportAPIView(BaseDnsTrustAPIView):
    def get(self, request, pk):
        try:
            job = get_scan_job(pk)
        except ValueError:
            raise NotFound("扫描任务不存在")

        if job.status != "completed":
            raise ScanJobNotCompletedError()

        try:
            pdf_content = build_scan_job_risk_report_pdf(job.id)
        except ValueError:
            raise NotFound("扫描任务不存在")
        except DnsRiskReportDependencyUnavailable as exc:
            raise ScanJobReportDependencyError(str(exc))
        except DnsRiskReportContextBuildError as exc:
            raise ScanJobReportBuildError(str(exc))
        except Exception as exc:
            raise ScanJobReportBuildError("报告上下文构建失败: %s" % exc)

        response = HttpResponse(pdf_content, content_type="application/pdf")
        response["Content-Disposition"] = 'attachment; filename="dns-risk-report-job-%s.pdf"' % job.id
        return response


class SetAnalysisAPIView(BaseDnsTrustAPIView):
    def get(self, request):
        raw_job_id = request.query_params.get("job_id", "").strip()
        raw_risk_types = request.query_params.get("risk_types", "").strip()
        raw_set_codes = request.query_params.get("set_codes", "").strip()
        job_id = None
        if raw_job_id:
            try:
                job_id = int(raw_job_id)
            except (TypeError, ValueError):
                raise ValidationError("扫描任务编号必须是数字")
        try:
            page = max(int(request.query_params.get("page", 1) or 1), 1)
            page_size = min(max(int(request.query_params.get("page_size", 20) or 20), 1), 100)
        except (TypeError, ValueError):
            raise ValidationError("分页参数必须是数字")
        risk_types = [item.strip() for item in raw_risk_types.split(",") if item.strip()]
        set_codes = [item.strip() for item in raw_set_codes.split(",") if item.strip()]
        start = parse_datetime(request.query_params.get("start", "").strip()) if request.query_params.get("start") else None
        end = parse_datetime(request.query_params.get("end", "").strip()) if request.query_params.get("end") else None
        if request.query_params.get("start") and not start:
            raise ValidationError("开始时间格式无效")
        if request.query_params.get("end") and not end:
            raise ValidationError("结束时间格式无效")
        payload = build_dns_set_analysis(
            environment=request.query_params.get("environment", "").strip() or DnsTrustDomain.ENV_PROD,
            window_code=request.query_params.get("window", "").strip() or "24h",
            job_id=job_id,
            risk_types=risk_types,
            set_codes=set_codes,
            operation=request.query_params.get("operation", "").strip() or "union",
            sources=request.query_params.get("sources", "").strip() or "active",
            start=start,
            end=end,
            page=page,
            page_size=page_size,
        )
        return Response(payload)


class OwnershipKpiAPIView(BaseDnsTrustAPIView):
    def get(self, request):
        environment = request.query_params.get("environment", "").strip() or DnsTrustDomain.ENV_PROD
        return Response(get_ownership_kpi_payload(environment=environment))


class MonitorProfileListCreateAPIView(BaseDnsTrustAPIView):
    def get(self, request):
        environment = request.query_params.get("environment", "").strip()
        rows = list_monitor_profiles(environment=environment)
        return Response({"results": DnsOwnershipMonitorProfileSerializer(rows, many=True).data, "total": len(rows)})

    def post(self, request):
        serializer = DnsOwnershipMonitorProfileCreateSerializer(data=request.data or {})
        serializer.is_valid(raise_exception=True)
        profile = create_monitor_profile(
            name=serializer.validated_data["name"],
            environment=serializer.validated_data.get("environment", DnsTrustDomain.ENV_PROD),
            enabled=serializer.validated_data.get("enabled", True),
            interval_seconds=serializer.validated_data.get("interval_seconds", 60),
            target_detection_seconds=serializer.validated_data.get("target_detection_seconds", 120),
            resolver=serializer.validated_data.get("resolver", "223.5.5.5"),
            resolver_pool=serializer.validated_data.get("resolver_pool") or [],
            timeout=serializer.validated_data.get("timeout", 3),
            concurrency=serializer.validated_data.get("concurrency"),
            keyword=serializer.validated_data.get("keyword", ""),
            limit=serializer.validated_data.get("limit"),
            domain_ids=serializer.validated_data.get("domain_ids") or [],
            host_ids=serializer.validated_data.get("host_ids") or [],
        )
        return Response(DnsOwnershipMonitorProfileSerializer(profile).data)


# ===== 开放情报接口 (Open Intel API) =====
import os  # noqa: E402

from django.http import FileResponse  # noqa: E402
from rest_framework.exceptions import NotAuthenticated  # noqa: E402
from rest_framework.permissions import AllowAny  # noqa: E402

from dnsrisk.intel_open import (  # noqa: E402
    build_intel_metadata_payload,
    create_intel_export_job,
    intel_api_key_ok,
    intel_export_dir,
    intel_verdicts_payload,
    normalize_intel_filters,
    parse_updated_since,
    serialize_intel_export_job,
)
from dnsrisk.models import IntelExportJob  # noqa: E402


class BaseIntelOpenAPIView(APIView):
    """第三方情报平台专用视图基类: JWT token (Authorization: Bearer) 或 X-Intel-Key 均可."""

    authentication_classes = (JSONWebTokenAuthentication,)
    permission_classes = (AllowAny,)

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        user = getattr(request, "user", None)
        if not ((user is not None and user.is_authenticated) or intel_api_key_ok(request)):
            raise NotAuthenticated("缺少有效凭证: 请携带 Authorization: Bearer <token> 或 X-Intel-Key")


class IntelVerdictListAPIView(BaseIntelOpenAPIView):
    """同步增量拉取最新风险判定结果, updated_since 传上次拉取返回的 serverTime."""

    def get(self, request):
        params = request.query_params
        updated_since_raw = params.get("updated_since", params.get("updatedSince", ""))
        updated_since = parse_updated_since(updated_since_raw)
        if updated_since_raw and updated_since is None:
            raise ValidationError("updated_since 需为 ISO8601 时间, 如 2026-09-01T00:00:00")
        updated_until_raw = params.get("updated_until", params.get("updatedUntil", ""))
        updated_until = parse_updated_since(updated_until_raw)
        if updated_until_raw and updated_until is None:
            raise ValidationError("updated_until 需为 ISO8601 时间, 如 2026-09-01T23:59:59")
        try:
            # 第三方平台传的是驼峰写法（riskType），两种写法都要认
            filters = normalize_intel_filters(
                {
                    "updated_since": updated_since.isoformat() if updated_since else "",
                    "updated_until": updated_until.isoformat() if updated_until else "",
                    "environment": params.get("environment", params.get("env", "")),
                    "risk_type": params.get("risk_type", params.get("riskType", "")),
                    "risk_group": params.get("risk_group", params.get("riskGroup", "")),
                    "status": params.get("status", ""),
                    "severity": params.get("severity", ""),
                    "confidence_tier": params.get("confidence_tier", params.get("confidenceTier", "")),
                    "method_code": params.get("method_code", params.get("methodCode", "")),
                    "keyword": params.get("keyword", ""),
                    "fqdn": params.get("fqdn") or params.get("host") or params.get("domain") or "",
                }
            )
        except ValueError as exc:
            raise ValidationError(str(exc))
        return Response(intel_verdicts_payload(filters, page=params.get("page", 1), page_size=params.get("page_size", 200)))


class IntelMetadataAPIView(BaseIntelOpenAPIView):
    """开放情报元数据：风险类型、判定状态、严重级别、检测方法、任务/导出状态等。"""

    def get(self, request):
        return Response(build_intel_metadata_payload())

    def post(self, request):
        return Response(build_intel_metadata_payload())


class IntelTldProbeAPIView(BaseIntelOpenAPIView):
    """只针对单个顶级域做根区委派探测，只返回顶级域相关风险（tld_deleted / tld_tampered）。"""

    @staticmethod
    def _parse_root_servers(value):
        if value is None:
            return None
        if isinstance(value, (list, tuple)):
            return [str(item).strip() for item in value if str(item or "").strip()][:8]
        import re

        return [item for item in re.split(r"[\s,;]+", str(value or "").strip()) if item][:8]

    def _handle(self, request, data):
        tld = data.get("tld") or data.get("domain") or ""
        if not str(tld or "").strip():
            raise ValidationError("缺少 tld 参数")
        environment = data.get("environment") or "prod"
        try:
            timeout = float(data.get("timeout") if data.get("timeout") not in (None, "") else 3)
            max_servers = int(data.get("maxServers") or data.get("max_servers") or 5)
        except (TypeError, ValueError):
            raise ValidationError("timeout 或 maxServers 参数格式错误")
        root_servers = self._parse_root_servers(
            data.get("rootServers") or data.get("root_servers") or data.get("rootServers")
        )
        risk_type = str(data.get("riskType") or data.get("risk_type") or "").strip()
        risk_types = [risk_type] if risk_type else None
        try:
            payload = probe_tld_root_verdict(
                tld=str(tld).strip(),
                environment=environment,
                timeout=timeout,
                root_servers=root_servers,
                max_servers=max_servers,
                risk_types=risk_types,
            )
        except ValueError as exc:
            raise ValidationError(str(exc))
        return Response(payload)

    def get(self, request):
        return self._handle(request, request.query_params.dict())

    def post(self, request):
        return self._handle(request, request.data or {})


class IntelExportJobListCreateAPIView(BaseIntelOpenAPIView):
    """导出任务列表与创建; 创建后由 Celery 后台生成结果文件."""

    def get(self, request):
        jobs = IntelExportJob.objects.all()[:50]
        return Response({"results": [serialize_intel_export_job(job) for job in jobs]})

    def post(self, request):
        try:
            job = create_intel_export_job(request.data or {})
        except ValueError as exc:
            raise ValidationError(str(exc))
        return Response(
            {"message": "导出任务已创建, 请轮询 job.status 至 completed 后下载", "job": serialize_intel_export_job(job)},
            status=status.HTTP_202_ACCEPTED,
        )


class IntelExportJobDetailAPIView(BaseIntelOpenAPIView):
    def get(self, request, pk):
        job = IntelExportJob.objects.filter(pk=pk).first()
        if not job:
            raise NotFound("导出任务不存在")
        return Response(serialize_intel_export_job(job))


class IntelExportJobDownloadAPIView(BaseIntelOpenAPIView):
    def get(self, request, pk):
        job = IntelExportJob.objects.filter(pk=pk).first()
        if not job:
            raise NotFound("导出任务不存在")
        if job.status != IntelExportJob.STATUS_COMPLETED or not job.result_file:
            raise ValidationError("导出任务尚未完成或已失败")
        file_path = os.path.join(intel_export_dir(), os.path.basename(job.result_file))
        if not os.path.isfile(file_path):
            raise NotFound("结果文件不存在或已被清理")
        content_types = {
            IntelExportJob.FORMAT_JSON: "application/json",
            IntelExportJob.FORMAT_NDJSON: "application/x-ndjson",
            IntelExportJob.FORMAT_CSV: "text/csv",
        }
        response = FileResponse(open(file_path, "rb"), content_type=content_types.get(job.format_code, "application/octet-stream"))
        response["Content-Disposition"] = 'attachment; filename="%s"' % job.result_file
        return response


# ===== 开放平台检测任务 (Intel Scan Tasks) =====
from dnsrisk.intel_scan import (  # noqa: E402
    create_intel_scan_task,
    list_intel_scan_task_results,
    serialize_intel_scan_task,
)
from dnsrisk.models import IntelScanTask  # noqa: E402


class IntelScanTaskListCreateAPIView(BaseIntelOpenAPIView):
    """开放平台提交域名检测任务(域名存独立表, 不进可信资产库); JWT token 或 X-Intel-Key 均可调用."""

    def get(self, request):
        tasks = IntelScanTask.objects.select_related("submitter").all()[:50]
        return Response({"results": [serialize_intel_scan_task(task) for task in tasks]})

    def post(self, request):
        try:
            task, invalid_domains = create_intel_scan_task(request.user, request.data or {})
        except ValueError as exc:
            raise ValidationError(str(exc))
        return Response(
            {
                "message": "检测任务已创建, 请轮询 task.status 至 completed 后取结果",
                "invalidDomains": invalid_domains,
                "task": serialize_intel_scan_task(task),
            },
            status=status.HTTP_202_ACCEPTED,
        )


class IntelScanTaskDetailAPIView(BaseIntelOpenAPIView):
    def get(self, request, pk):
        task = IntelScanTask.objects.select_related("submitter").filter(pk=pk).first()
        if not task:
            raise NotFound("检测任务不存在")
        return Response(serialize_intel_scan_task(task))


class IntelScanTaskResultsAPIView(BaseIntelOpenAPIView):
    def get(self, request, pk):
        task = IntelScanTask.objects.filter(pk=pk).first()
        if not task:
            raise NotFound("检测任务不存在")
        params = request.query_params
        return Response(
            list_intel_scan_task_results(
                task,
                status=params.get("status", ""),
                keyword=params.get("keyword", ""),
                fqdn=params.get("fqdn") or params.get("host") or params.get("domain") or "",
                page=params.get("page", 1),
                page_size=params.get("page_size", 50),
            )
        )


class VerdictReviewAPIView(BaseDnsTrustAPIView):
    def post(self, request, pk):
        label = request.data.get("reviewStatus") or request.data.get("label") or ""
        note = request.data.get("reviewNote") or request.data.get("note") or ""
        try:
            payload = submit_risk_feedback(
                verdict_id=pk,
                label=label,
                note=note,
                reviewer=request.user if getattr(request.user, "is_authenticated", False) else None,
            )
        except ValueError as exc:
            raise ValidationError({"detail": str(exc)})
        return Response({"code": 20000, "msg": "success", "data": payload})


class RiskFeedbackCreateAPIView(BaseDnsTrustAPIView):
    def post(self, request):
        try:
            payload = submit_risk_feedback(
                verdict_id=request.data.get("verdictId") or request.data.get("verdict_id"),
                host_id=request.data.get("hostId") or request.data.get("host_id"),
                risk_type=request.data.get("riskType") or request.data.get("risk_type") or "",
                label=request.data.get("label") or request.data.get("reviewStatus") or "",
                note=request.data.get("note") or request.data.get("reviewNote") or "",
                reviewer=request.user if getattr(request.user, "is_authenticated", False) else None,
            )
        except ValueError as exc:
            raise ValidationError({"detail": str(exc)})
        return Response({"code": 20000, "msg": "success", "data": payload})


class RuleQualityAPIView(BaseDnsTrustAPIView):
    def get(self, request):
        environment = str(request.query_params.get("environment") or "").strip()
        try:
            days = int(request.query_params.get("days") or 30)
        except (TypeError, ValueError):
            days = 30
        return Response(
            {
                "code": 20000,
                "msg": "success",
                "data": get_rule_quality_stats(environment=environment, days=days),
            }
        )
