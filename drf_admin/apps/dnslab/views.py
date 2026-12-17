from django.conf import settings
from django.http import HttpResponse
from rest_framework import status
from rest_framework.exceptions import APIException, NotFound
from rest_framework.permissions import AllowAny
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.throttling import SimpleRateThrottle
from rest_framework.views import APIView
from rest_framework_jwt.authentication import JSONWebTokenAuthentication

from dnslab.demo import (
    build_case_results_payload,
    build_case_summary_payload,
    build_demo_detection_detail_payload,
    build_demo_run_payload,
    build_midterm_review_run_payload,
    cancel_demo_run,
    cancel_midterm_review_run,
    create_demo_run,
    create_midterm_review_run,
    execute_midterm_review_step,
    get_active_demo_run,
    get_active_demo_construct_payload,
    get_active_demo_detection_payload,
    get_demo_run,
    list_midterm_review_runs,
    start_demo_detection,
    trigger_case_demo_run,
)
from dnslab.serializers import (
    DnsLabDemoRunCreateSerializer,
    DnsMidtermReviewRunCreateSerializer,
    DnsLabQuerySerializer,
    DnsLabScenarioChangeSerializer,
    DnsLabStartSerializer,
)
from dnslab.services import (
    get_meta_payload,
    get_status_payload,
    reset_lab,
    run_query,
    set_dynamic_scenario,
    start_lab,
    stop_lab,
)
from dnsrisk.reporting import (
    DnsRiskReportContextBuildError,
    DnsRiskReportDependencyUnavailable,
    build_demo_run_risk_report_pdf,
)
from dnsrisk.services import import_lab_trusted_baseline


class BaseDnsLabAPIView(APIView):
    authentication_classes = (JSONWebTokenAuthentication,)
    permission_classes = (IsAuthenticated,)


class PublicDnsLabThrottle(SimpleRateThrottle):
    """公开演示接口的限流器，速率由 ``DNSLAB_PUBLIC_API_THROTTLE_RATE`` 控制。"""

    scope = 'dns_lab_public'

    def get_rate(self):
        return getattr(settings, 'DNSLAB_PUBLIC_API_THROTTLE_RATE', '30/min')

    def get_cache_key(self, request, view):
        return self.cache_format % {
            'scope': self.scope,
            'ident': self.get_ident(request),
        }


class PublicDnsLabAPIView(APIView):
    """公开演示接口（/dns_threat/ 前缀）。

    演示页面需要匿名访问，但这些接口会重建靶场 zone、重启 BIND 容器，
    因此：默认限流、可用 ``DNSLAB_PUBLIC_API_ENABLED=false`` 整体关闭。
    """

    authentication_classes = ()
    permission_classes = (AllowAny,)
    throttle_classes = (PublicDnsLabThrottle,)

    def initial(self, request, *args, **kwargs):
        if not getattr(settings, 'DNSLAB_PUBLIC_API_ENABLED', True):
            raise NotFound("公开演示接口已关闭")
        super().initial(request, *args, **kwargs)


class DemoRunReportDependencyError(APIException):
    status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    default_detail = "演示报告渲染依赖不可用"


class DemoRunReportBuildError(APIException):
    status_code = status.HTTP_500_INTERNAL_SERVER_ERROR
    default_detail = "演示报告上下文构建失败"


class MetaAPIView(BaseDnsLabAPIView):
    def get(self, request):
        return Response(get_meta_payload())


class StatusAPIView(BaseDnsLabAPIView):
    def get(self, request):
        return Response(get_status_payload())


class StartAPIView(BaseDnsLabAPIView):
    def post(self, request):
        serializer = DnsLabStartSerializer(data=request.data or {})
        serializer.is_valid(raise_exception=True)
        start_lab(scale=serializer.validated_data["scale"])
        return Response(get_status_payload())


class StopAPIView(BaseDnsLabAPIView):
    def post(self, request):
        stop_lab()
        return Response(get_status_payload())


class ResetAPIView(BaseDnsLabAPIView):
    def post(self, request):
        serializer = DnsLabStartSerializer(data=request.data or {})
        serializer.is_valid(raise_exception=True)
        reset_lab(scale=serializer.validated_data["scale"])
        return Response(get_status_payload())


class ScenarioStateAPIView(BaseDnsLabAPIView):
    def post(self, request, code, action):
        serializer = DnsLabScenarioChangeSerializer(
            data={"action": action},
            context={"scenario_code": code},
        )
        serializer.is_valid(raise_exception=True)
        set_dynamic_scenario(code, active=action == "activate")
        return Response(get_status_payload())


class QueryAPIView(BaseDnsLabAPIView):
    def post(self, request):
        serializer = DnsLabQuerySerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        return Response(run_query(**serializer.validated_data))


class TrustedImportAPIView(BaseDnsLabAPIView):
    def post(self, request):
        return Response(import_lab_trusted_baseline())


class MidtermReviewRunListCreateAPIView(BaseDnsLabAPIView):
    def get(self, request):
        return Response(
            list_midterm_review_runs(
                page=request.query_params.get("page") or 1,
                page_size=request.query_params.get("page_size") or request.query_params.get("pageSize") or 20,
            )
        )

    def post(self, request):
        serializer = DnsMidtermReviewRunCreateSerializer(data=request.data or {})
        serializer.is_valid(raise_exception=True)
        try:
            run = create_midterm_review_run(
                requested_by=request.user,
                seed=serializer.validated_data.get("seed", ""),
                auto_start=serializer.validated_data.get("autoStart", False),
            )
        except ValueError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_409_CONFLICT)
        return Response(build_midterm_review_run_payload(run.id))


class MidtermReviewRunDetailAPIView(BaseDnsLabAPIView):
    def get(self, request, pk):
        try:
            return Response(build_midterm_review_run_payload(pk))
        except ValueError:
            raise NotFound("正式评审实验不存在")


class MidtermReviewRunCancelAPIView(BaseDnsLabAPIView):
    def post(self, request, pk):
        try:
            return Response(cancel_midterm_review_run(pk))
        except ValueError:
            raise NotFound("正式评审实验不存在")


class MidtermReviewStepExecuteAPIView(BaseDnsLabAPIView):
    def post(self, request, pk, step_no):
        try:
            return Response(execute_midterm_review_step(pk, step_no, executed_by=request.user))
        except RuntimeError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_409_CONFLICT)
        except ValueError:
            raise NotFound("正式评审实验或步骤不存在")


class DemoRunListCreateAPIView(PublicDnsLabAPIView):
    def post(self, request):
        serializer = DnsLabDemoRunCreateSerializer(data=request.data or {})
        serializer.is_valid(raise_exception=True)
        return Response(create_demo_run(seed=serializer.validated_data.get("seed", "")))


class DemoRunActiveConstructAPIView(PublicDnsLabAPIView):
    def get(self, request):
        return Response(get_active_demo_construct_payload())


class DemoRunActiveDetectAPIView(PublicDnsLabAPIView):
    def get(self, request):
        return Response(get_active_demo_detection_payload())


class DemoRunDetailAPIView(PublicDnsLabAPIView):
    def get(self, request, pk):
        try:
            run = get_demo_run(pk)
        except ValueError:
            raise NotFound("演示会话不存在")
        return Response(build_demo_run_payload(run))


class DemoRunDetectionStartAPIView(PublicDnsLabAPIView):
    def post(self, request, pk):
        try:
            return Response(start_demo_detection(pk))
        except ValueError as exc:
            raise NotFound(str(exc))


class DemoRunRiskDetectionDetailAPIView(PublicDnsLabAPIView):
    def get(self, request, pk, risk_type):
        try:
            return Response(build_demo_detection_detail_payload(pk, risk_type))
        except ValueError as exc:
            raise NotFound(str(exc))


class DemoRunCancelAPIView(BaseDnsLabAPIView):
    def post(self, request, pk):
        try:
            run = cancel_demo_run(pk)
        except ValueError:
            raise NotFound("演示会话不存在")
        if not run:
            raise NotFound("演示会话不存在")
        return Response(get_status_payload())


class DemoRunReportAPIView(BaseDnsLabAPIView):
    def get(self, request, pk):
        try:
            pdf_content = build_demo_run_risk_report_pdf(pk)
        except ValueError:
            raise NotFound("演示会话不存在")
        except DnsRiskReportDependencyUnavailable as exc:
            raise DemoRunReportDependencyError(str(exc))
        except DnsRiskReportContextBuildError as exc:
            raise DemoRunReportBuildError(str(exc))
        except Exception as exc:
            raise DemoRunReportBuildError("演示报告上下文构建失败: %s" % exc)
        response = HttpResponse(pdf_content, content_type="application/pdf")
        response["Content-Disposition"] = 'attachment; filename="dns-lab-demo-report-%s.pdf"' % pk
        return response


class CaseDashboardAPIView(BaseDnsLabAPIView):
    def get(self, request):
        return Response(
            {
                "status": get_status_payload(),
                "construct": get_active_demo_construct_payload(),
                "detect": get_active_demo_detection_payload(),
                "caseSummary": build_case_summary_payload(),
            }
        )


class CaseStateAPIView(BaseDnsLabAPIView):
    def post(self, request):
        action = str((request.data or {}).get("action") or "").strip().lower()
        scale = str((request.data or {}).get("scale") or "dev").strip() or "dev"
        if action in {"normal", "restore", "reset"}:
            current_run = get_active_demo_run()
            if current_run:
                cancel_demo_run(current_run.id, reason="案例演示已恢复 normal", suppress_artifact_reload=True)
            reset_lab(scale=scale)
            return Response(
                {
                    "state": "normal",
                    "status": get_status_payload(),
                    "construct": get_active_demo_construct_payload(),
                    "detect": get_active_demo_detection_payload(),
                    "caseSummary": build_case_summary_payload(),
                }
            )
        if action in {"active", "start", "create"}:
            run = create_demo_run(seed=str((request.data or {}).get("seed") or ""))
            return Response({"state": "active", "run": run, "caseSummary": build_case_summary_payload(run["id"])})
        return Response(
            {"detail": "unsupported action", "supportedActions": ["normal", "active"]},
            status=status.HTTP_400_BAD_REQUEST,
        )


class TriggerCaseTestAPIView(BaseDnsLabAPIView):
    def post(self, request):
        data = request.data or {}
        case_id = data.get("caseId") or data.get("case") or "both"
        passive_clues = data.get("passiveClues") or []
        return Response(trigger_case_demo_run(case_id=case_id, seed=str(data.get("seed") or ""), passive_clues=passive_clues))


class CaseSummaryAPIView(BaseDnsLabAPIView):
    def get(self, request, pk):
        try:
            return Response(build_case_summary_payload(pk))
        except ValueError:
            raise NotFound("演示会话不存在")


class CaseResultsAPIView(BaseDnsLabAPIView):
    def get(self, request, pk):
        try:
            return Response(build_case_results_payload(pk))
        except ValueError:
            raise NotFound("演示会话不存在")


class ExportCaseResultsAPIView(DemoRunReportAPIView):
    def get(self, request):
        run = get_active_demo_run()
        if not run:
            raise NotFound("演示会话不存在")
        return super().get(request, run.id)
