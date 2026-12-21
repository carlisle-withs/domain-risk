import hmac
import json
import datetime

from celery import current_app
from django.conf import settings
from django.utils import timezone
from rest_framework import status
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.parsers import FormParser, MultiPartParser
from rest_framework.response import Response
from rest_framework.throttling import AnonRateThrottle
from rest_framework.views import APIView
from rest_framework_jwt.authentication import JSONWebTokenAuthentication

from oauth.utils import get_request_ip
from netprobe.constants import AGENT_STATUS_DISABLED, AGENT_STATUS_ONLINE, NODE_TRANSPORT_MQTT
from netprobe.models import (
    NetProbeBatchExecution,
    NetProbeBatchResult,
    NetProbeBatchTask,
    NetProbeExecution,
    NetProbeNode,
    NetProbeRegion,
    NetProbeTask,
    ProbeAgent,
    ProbeJob,
)
from netprobe.selectors.agent_reporting import build_agent_payload, build_agents_payload
from netprobe.selectors.batch_reporting import (
    build_batch_execution_payload,
    build_batch_execution_summary,
    build_batch_result_detail_payload,
    build_batch_results_payload,
    build_batch_task_detail_payload,
    build_batch_task_executions_payload,
    build_batch_task_payload,
    build_batch_task_payloads,
)
from netprobe.selectors.reporting import (
    build_execution_payload,
    build_meta_payload,
    build_task_executions_payload,
    build_task_payload,
    build_task_payloads,
)
from netprobe.selectors.risk_board import (
    build_risk_board_batch_risk_overview,
    build_risk_board_dates,
    build_risk_board_globe_layers,
    build_risk_board_meta,
    build_risk_board_node_distribution,
    build_risk_board_overview,
    build_risk_board_overview_by_date,
)
from netprobe.selectors.passive_alerts import build_passive_alerts_overview
from netprobe.serializers import (
    BatchTaskListQuerySerializer,
    BatchResultsQuerySerializer,
    BatchTaskCreateSerializer,
    BatchTaskUpdateSerializer,
    PassiveAlertsQuerySerializer,
    ProbeAgentRegisterSerializer,
    ProbeAgentUpdateSerializer,
    TaskCreateSerializer,
    TaskListQuerySerializer,
    TaskUpdateSerializer,
)
from netprobe.services.batch import (
    build_batch_execution,
    clean_batch_options,
    create_batch_task_with_execution,
    parse_batch_input,
    replace_batch_task_targets,
)
from netprobe.services.executors import clean_dns_probe_options
from netprobe.services.advanced import (
    detect_dns_traffic_anomalies,
    evaluate_dns_service_quality,
    fuse_distributed_events,
)
from netprobe.services.mqtt_bridge import build_agent_register_response
from netprobe.services.scheduling import (
    build_execution,
    compute_next_run_at,
    disable_or_delete_batch_periodic_task,
    disable_or_delete_periodic_task,
    normalize_region_codes,
    sync_batch_periodic_task,
    sync_periodic_task,
)
from netprobe.tasks import dispatch_batch_execution, dispatch_probe_execution


def enqueue_batch_execution(execution_id, trigger_type=None):
    kwargs = {"execution_id": execution_id}
    if trigger_type:
        kwargs["trigger_type"] = trigger_type
    return dispatch_batch_execution.apply_async(
        kwargs=kwargs,
        queue="netprobe_default",
        routing_key="netprobe_default",
    )


class BaseNetProbeAPIView(APIView):
    authentication_classes = (JSONWebTokenAuthentication,)
    permission_classes = ()
    require_login = True

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        if self.require_login:
            ensure_login(request)


def ensure_login(request):
    if not request.user or not request.user.is_authenticated:
        raise PermissionDenied("请先登录")


def get_proxy_client_certificate(request):
    verify_status = request.META.get("HTTP_X_SSL_CLIENT_VERIFY", "")
    fingerprint = request.META.get("HTTP_X_SSL_CLIENT_FINGERPRINT", "")
    subject = request.META.get("HTTP_X_SSL_CLIENT_S_DN", "")
    allow_insecure = bool(getattr(settings, "PROBE_ALLOW_INSECURE_LOCAL_REGISTER", False))
    shared_token = str(getattr(settings, "PROBE_REGISTER_SHARED_TOKEN", "") or "")
    remote_addr = request.META.get("REMOTE_ADDR", "")
    request_token = request.META.get("HTTP_X_PROBE_TOKEN", "")
    if allow_insecure and remote_addr in {"127.0.0.1", "::1"}:
        return fingerprint or "dev-local-fingerprint", subject or "CN=local-dev-probe"
    if shared_token and request_token and hmac.compare_digest(request_token, shared_token):
        client_label = request.META.get("HTTP_X_FORWARDED_FOR") or remote_addr or "token-client"
        return "token:%s" % client_label, "CN=probe-token"
    if verify_status != "SUCCESS":
        raise PermissionDenied("mTLS 证书校验失败")
    if not fingerprint:
        raise PermissionDenied("缺少客户端证书指纹")
    return fingerprint, subject


class MetaAPIView(BaseNetProbeAPIView):
    def get(self, request):
        return Response(build_meta_payload())


class RiskBoardMetaAPIView(BaseNetProbeAPIView):
    def get(self, request):
        ensure_login(request)
        return Response(build_risk_board_meta())


class RiskBoardOverviewAPIView(BaseNetProbeAPIView):
    def get(self, request):
        ensure_login(request)
        return Response(
            build_risk_board_overview(
                window_code=request.query_params.get("window") or "24h",
                protocol_code=request.query_params.get("protocol") or "all",
                environment=request.query_params.get("environment") or "prod",
            )
        )


class RiskBoardNodeDistributionAPIView(BaseNetProbeAPIView):
    def get(self, request):
        ensure_login(request)
        return Response(
            build_risk_board_node_distribution(
                window_code=request.query_params.get("window") or "24h",
                protocol_code=request.query_params.get("protocol") or "all",
                environment=request.query_params.get("environment") or "prod",
            )
        )


class RiskBoardBatchRiskOverviewAPIView(BaseNetProbeAPIView):
    def get(self, request):
        ensure_login(request)
        return Response(
            build_risk_board_batch_risk_overview(
                window_code=request.query_params.get("window") or "24h",
                protocol_code=request.query_params.get("protocol") or "all",
                environment=request.query_params.get("environment") or "prod",
            )
        )


class RiskBoardGlobeLayersAPIView(BaseNetProbeAPIView):
    def get(self, request):
        ensure_login(request)
        return Response(
            build_risk_board_globe_layers(
                window_code=request.query_params.get("window") or "24h",
                environment=request.query_params.get("environment") or "prod",
            )
        )


class PassiveAlertsOverviewAPIView(BaseNetProbeAPIView):
    def get(self, request):
        ensure_login(request)
        serializer = PassiveAlertsQuerySerializer(data=request.query_params)
        serializer.is_valid(raise_exception=True)
        return Response(build_passive_alerts_overview(serializer.validated_data))


class RiskBoardDatesAPIView(BaseNetProbeAPIView):
    def get(self, request):
        ensure_login(request)
        return Response(build_risk_board_dates())


class RiskBoardOverviewByDateAPIView(BaseNetProbeAPIView):
    def get(self, request):
        ensure_login(request)
        date_str = request.query_params.get("date")
        if not date_str:
            return Response({"error": "date parameter is required"}, status=400)
        try:
            from datetime import datetime
            date = datetime.strptime(date_str, "%Y-%m-%d").date()
        except ValueError:
            return Response({"error": "invalid date format, use YYYY-MM-DD"}, status=400)
        protocols = request.query_params.get("protocols")
        return Response(
            build_risk_board_overview_by_date(
                date=date,
                protocols=protocols or "all",
            )
        )


class TaskListCreateAPIView(BaseNetProbeAPIView):
    throttle_classes = [AnonRateThrottle]
    require_login = False

    def get(self, request):
        if not request.user or not request.user.is_authenticated:
            raise PermissionDenied("请先登录后查看监控任务")
        serializer = TaskListQuerySerializer(data=request.query_params)
        serializer.is_valid(raise_exception=True)
        queryset = NetProbeTask.objects.filter(created_by=request.user).order_by("-id")
        if serializer.validated_data.get("mode"):
            queryset = queryset.filter(mode=serializer.validated_data["mode"])
        if serializer.validated_data.get("protocol"):
            queryset = queryset.filter(protocol=serializer.validated_data["protocol"])
        data = build_task_payloads(queryset.select_related("created_by")[:100])
        return Response({"results": data, "total": queryset.count()})

    def post(self, request):
        serializer = TaskCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data
        options = dict(data.get("options") or {})
        if data["mode"] == NetProbeTask.MODE_ONCE and data["protocol"] in (
            NetProbeTask.PROTOCOL_MTR,
            NetProbeTask.PROTOCOL_TRACEROUTE,
        ):
            options.setdefault("complete_on_unreached", True)
        data["options"] = options

        if data["mode"] == NetProbeTask.MODE_SCHEDULE and (not request.user or not request.user.is_authenticated):
            raise PermissionDenied("定时监控任务需要登录后创建")

        task = NetProbeTask(
            mode=data["mode"],
            protocol=data["protocol"],
            target=data["target"],
            target_display=data["target_display"],
            schedule_cron=data["schedule"],
            created_by=request.user if request.user and request.user.is_authenticated else None,
            client_ip=get_request_ip(request),
            source=NetProbeTask.SOURCE_USER if request.user and request.user.is_authenticated else NetProbeTask.SOURCE_PUBLIC,
        )
        task.set_region_codes(data["regions"])
        task.set_options(data["options"])
        task.save()

        if task.mode == NetProbeTask.MODE_SCHEDULE:
            sync_periodic_task(task)
            return Response(build_task_payload(task), status=status.HTTP_201_CREATED)

        execution = build_execution(task, trigger_type=NetProbeExecution.TRIGGER_MANUAL)
        dispatch_probe_execution.delay(execution_id=execution.id, trigger_type=NetProbeExecution.TRIGGER_MANUAL)
        payload = build_task_payload(task)
        payload["latestExecution"] = {"id": execution.id, "executionNo": execution.execution_no, "status": execution.status}
        payload["resultUrl"] = "/network-probe/result/%s" % execution.id
        return Response(payload, status=status.HTTP_201_CREATED)


class TaskDetailAPIView(BaseNetProbeAPIView):
    def get_object(self, pk):
        try:
            return NetProbeTask.objects.get(pk=pk)
        except NetProbeTask.DoesNotExist:
            raise ValidationError("任务不存在")

    def ensure_task_access(self, request, task, mutate=False):
        # 有归属的任务（created_by 非空）只有创建者本人可读写；匿名创建的一次性任务保持开放给已登录用户。
        if task.created_by_id:
            if not request.user or not request.user.is_authenticated:
                raise PermissionDenied("请先登录")
            if task.created_by_id != request.user.id:
                raise PermissionDenied("无权访问该任务")
        elif task.mode == NetProbeTask.MODE_SCHEDULE or mutate:
            if not request.user or not request.user.is_authenticated:
                raise PermissionDenied("请先登录")

    def get(self, request, pk):
        task = self.get_object(pk)
        self.ensure_task_access(request, task, mutate=False)
        return Response(build_task_payload(task))

    def patch(self, request, pk):
        task = self.get_object(pk)
        self.ensure_task_access(request, task, mutate=True)
        if task.mode != NetProbeTask.MODE_SCHEDULE:
            raise ValidationError("仅定时任务支持编辑")
        serializer = TaskUpdateSerializer(data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data
        for field in ("target", "target_display"):
            if field in data:
                setattr(task, field, data[field])
        if "schedule" in data:
            task.schedule_cron = data["schedule"]
        if "regions" in data:
            task.set_region_codes(data["regions"])
        if "options" in data:
            options = task.options
            options.update(data["options"])
            if task.protocol == NetProbeTask.PROTOCOL_DNS:
                try:
                    options = clean_dns_probe_options(task.target, options)
                except ValueError as exc:
                    raise ValidationError({"options": str(exc)})
            task.set_options(options)
        if "is_enabled" in data:
            task.is_enabled = data["is_enabled"]
            task.status = NetProbeTask.STATUS_PENDING if task.is_enabled else NetProbeTask.STATUS_DISABLED
        task.save()
        sync_periodic_task(task)
        disable_or_delete_periodic_task(task, delete=False)
        return Response(build_task_payload(task))

    def delete(self, request, pk):
        task = self.get_object(pk)
        self.ensure_task_access(request, task, mutate=True)
        disable_or_delete_periodic_task(task, delete=True)
        task.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)


class TaskExecutionsAPIView(BaseNetProbeAPIView):
    def get(self, request, pk):
        try:
            task = NetProbeTask.objects.get(pk=pk)
        except NetProbeTask.DoesNotExist:
            raise ValidationError("任务不存在")
        if task.created_by_id:
            if not request.user or not request.user.is_authenticated or task.created_by_id != request.user.id:
                raise PermissionDenied("无权访问该任务历史")
        elif task.mode == NetProbeTask.MODE_SCHEDULE:
            if not request.user or not request.user.is_authenticated:
                raise PermissionDenied("无权访问该任务历史")
        return Response({"results": build_task_executions_payload(task)})


class ExecutionDetailAPIView(BaseNetProbeAPIView):
    def get(self, request, pk):
        try:
            execution = NetProbeExecution.objects.select_related("task").get(pk=pk)
        except NetProbeExecution.DoesNotExist:
            raise ValidationError("执行记录不存在")
        task = execution.task
        if task is not None and task.created_by_id:
            if not request.user or not request.user.is_authenticated or task.created_by_id != request.user.id:
                raise PermissionDenied("无权访问该执行记录")
        return Response(build_execution_payload(execution))


class BatchAccessMixin:
    @staticmethod
    def ensure_authenticated(request):
        if not request.user or not request.user.is_authenticated:
            raise PermissionDenied("请先登录")

    def get_batch_task(self, pk):
        try:
            return NetProbeBatchTask.objects.select_related("created_by").get(pk=pk)
        except NetProbeBatchTask.DoesNotExist:
            raise ValidationError("批量任务不存在")

    def get_batch_execution(self, pk):
        try:
            return NetProbeBatchExecution.objects.select_related("task", "task__created_by").get(pk=pk)
        except NetProbeBatchExecution.DoesNotExist:
            raise ValidationError("批量执行不存在")

    def get_batch_result(self, pk):
        try:
            return NetProbeBatchResult.objects.select_related("execution", "execution__task", "execution__task__created_by").get(
                pk=pk
            )
        except NetProbeBatchResult.DoesNotExist:
            raise ValidationError("批量结果不存在")

    def ensure_batch_task_access(self, request, task):
        self.ensure_authenticated(request)
        if task.created_by_id and task.created_by_id != request.user.id:
            raise PermissionDenied("无权访问该批量任务")

    def ensure_batch_execution_access(self, request, execution):
        self.ensure_batch_task_access(request, execution.task)

    def ensure_batch_result_access(self, request, result):
        self.ensure_batch_task_access(request, result.execution.task)


class BatchTaskCreateAPIView(BatchAccessMixin, BaseNetProbeAPIView):
    parser_classes = (MultiPartParser, FormParser)

    def get(self, request):
        self.ensure_authenticated(request)
        serializer = BatchTaskListQuerySerializer(data=request.query_params)
        serializer.is_valid(raise_exception=True)
        queryset = NetProbeBatchTask.objects.filter(created_by=request.user).order_by("-id")
        if serializer.validated_data.get("mode"):
            queryset = queryset.filter(mode=serializer.validated_data["mode"])
        if serializer.validated_data.get("protocol"):
            queryset = queryset.filter(protocol=serializer.validated_data["protocol"])
        if serializer.validated_data.get("start_date"):
            start_at = datetime.datetime.combine(serializer.validated_data["start_date"], datetime.time.min)
            if settings.USE_TZ:
                start_at = timezone.make_aware(start_at, timezone.get_current_timezone())
            queryset = queryset.filter(create_time__gte=start_at)
        if serializer.validated_data.get("end_date"):
            end_at = datetime.datetime.combine(serializer.validated_data["end_date"], datetime.time.max)
            if settings.USE_TZ:
                end_at = timezone.make_aware(end_at, timezone.get_current_timezone())
            queryset = queryset.filter(create_time__lte=end_at)
        total = queryset.count()
        page = serializer.validated_data["page"]
        size = serializer.validated_data["size"]
        start = (page - 1) * size
        end = start + size
        return Response({"results": build_batch_task_payloads(queryset.select_related("created_by")[start:end]), "total": total})

    def post(self, request):
        self.ensure_authenticated(request)
        serializer = BatchTaskCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data
        parsed_input = parse_batch_input(
            protocol=data["protocol"],
            input_mode=data["input_mode"],
            targets_text=data.get("targets_text", ""),
            uploaded_file=data.get("file"),
        )
        task, execution = create_batch_task_with_execution(
            protocol=data["protocol"],
            input_mode=data["input_mode"],
            source_file_name=getattr(data.get("file"), "name", ""),
            region_codes=data["regions"],
            options=data["options"],
            parsed_input=parsed_input,
            created_by=request.user,
            client_ip=get_request_ip(request),
            mode=data["mode"],
            schedule_cron=data.get("schedule", ""),
        )
        if task.mode == NetProbeBatchTask.MODE_SCHEDULE:
            sync_batch_periodic_task(task)
        else:
            async_result = enqueue_batch_execution(execution.id)
            execution.worker_task_id = async_result.id
            execution.save(update_fields=["worker_task_id", "update_time"])
        payload = {
            "taskId": task.id,
            "executionId": execution.id if execution else None,
            "task": build_batch_task_payload(task),
            "execution": build_batch_execution_summary(execution),
            "inputStats": {
                "totalInputCount": task.total_input_count,
                "validTargetCount": task.valid_target_count,
                "invalidTargetCount": task.invalid_target_count,
                "duplicateCount": task.duplicate_count,
            },
            "resultUrl": "/network-probe/batch-result/%s" % execution.id if execution else "",
        }
        return Response(payload, status=status.HTTP_201_CREATED)


class BatchTaskDetailAPIView(BatchAccessMixin, BaseNetProbeAPIView):
    parser_classes = (MultiPartParser, FormParser)

    def get(self, request, pk):
        task = self.get_batch_task(pk)
        self.ensure_batch_task_access(request, task)
        return Response(build_batch_task_detail_payload(task))

    def patch(self, request, pk):
        task = self.get_batch_task(pk)
        self.ensure_batch_task_access(request, task)
        if task.mode != NetProbeBatchTask.MODE_SCHEDULE:
            raise ValidationError("仅定时批量任务支持编辑")
        serializer = BatchTaskUpdateSerializer(data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data

        if "protocol" in data:
            task.protocol = data["protocol"]
        if "schedule" in data:
            task.schedule_cron = data.get("schedule", "")
        if "regions" in data:
            task.set_region_codes(data["regions"])
        if "options" in data:
            task.set_options(clean_batch_options(task.protocol, data["options"]))
        if "is_enabled" in data:
            task.is_enabled = data["is_enabled"]
            task.status = NetProbeBatchTask.STATUS_PENDING if task.is_enabled else NetProbeBatchTask.STATUS_DISABLED
        update_fields = ["update_time"]
        if "protocol" in data:
            update_fields.append("protocol")
        if "schedule" in data:
            update_fields.append("schedule_cron")
        if "regions" in data:
            update_fields.append("region_codes_text")
        if "options" in data:
            update_fields.append("options_text")
        if "is_enabled" in data:
            update_fields.extend(["is_enabled", "status"])
        task.save(update_fields=update_fields)

        input_mode = data.get("input_mode")
        has_targets_update = (
            "targets_text" in data
            or data.get("file") is not None
            or input_mode is not None
        )
        if has_targets_update:
            effective_input_mode = input_mode or task.input_mode
            parsed_input = parse_batch_input(
                protocol=task.protocol,
                input_mode=effective_input_mode,
                targets_text=data.get("targets_text", ""),
                uploaded_file=data.get("file"),
            )
            replace_batch_task_targets(
                task,
                parsed_input,
                input_mode=effective_input_mode,
                source_file_name=getattr(data.get("file"), "name", task.source_file_name),
                region_codes=data.get("regions"),
            )

        sync_batch_periodic_task(task)
        disable_or_delete_batch_periodic_task(task, delete=False)
        return Response(build_batch_task_detail_payload(task))

    def delete(self, request, pk):
        task = self.get_batch_task(pk)
        self.ensure_batch_task_access(request, task)
        disable_or_delete_batch_periodic_task(task, delete=True)
        task.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)


class BatchTaskRerunAPIView(BatchAccessMixin, BaseNetProbeAPIView):
    def post(self, request, pk):
        task = self.get_batch_task(pk)
        self.ensure_batch_task_access(request, task)
        execution = build_batch_execution(task, trigger_type=NetProbeBatchExecution.TRIGGER_RETRY)
        task.status = NetProbeBatchTask.STATUS_PENDING
        task.finished_at = None
        task.save(update_fields=["status", "finished_at", "update_time"])
        async_result = enqueue_batch_execution(
            execution.id,
            trigger_type=NetProbeBatchExecution.TRIGGER_RETRY,
        )
        execution.worker_task_id = async_result.id
        execution.save(update_fields=["worker_task_id", "update_time"])
        return Response(
            {
                "taskId": task.id,
                "executionId": execution.id,
                "task": build_batch_task_payload(task),
                "execution": build_batch_execution_summary(execution),
                "resultUrl": "/network-probe/batch-result/%s" % execution.id,
            },
            status=status.HTTP_201_CREATED,
        )


class BatchExecutionDetailAPIView(BatchAccessMixin, BaseNetProbeAPIView):
    def get(self, request, pk):
        execution = self.get_batch_execution(pk)
        self.ensure_batch_execution_access(request, execution)
        return Response(build_batch_execution_payload(execution))


class BatchExecutionStopAPIView(BatchAccessMixin, BaseNetProbeAPIView):
    def post(self, request, pk):
        execution = self.get_batch_execution(pk)
        self.ensure_batch_execution_access(request, execution)
        if execution.status not in (NetProbeBatchExecution.STATUS_PENDING, NetProbeBatchExecution.STATUS_RUNNING):
            return Response(build_batch_execution_payload(execution))

        now = timezone.now()
        success_count = execution.results.filter(success=True).count()
        failed_count = execution.results.filter(success=False).count()
        total_count = success_count + failed_count
        execution.stop_requested_at = execution.stop_requested_at or now
        execution.cancelled_at = execution.cancelled_at or now
        execution.status = NetProbeBatchExecution.STATUS_CANCELLED
        execution.finished_at = execution.finished_at or now
        execution.success_count = success_count
        execution.failed_count = failed_count
        execution.availability_ratio = round((success_count / max(total_count, 1)) * 100, 2) if total_count else 0
        execution.summary_message = "执行已停止，已完成 %s 项检测" % total_count
        execution.save(
            update_fields=[
                "stop_requested_at",
                "cancelled_at",
                "status",
                "finished_at",
                "success_count",
                "failed_count",
                "availability_ratio",
                "summary_message",
                "update_time",
            ]
        )

        task = execution.task
        task.status = NetProbeBatchTask.STATUS_CANCELLED
        task.finished_at = execution.finished_at
        task.last_run_at = execution.finished_at
        if task.mode == NetProbeBatchTask.MODE_SCHEDULE:
            task.next_run_at = compute_next_run_at(task.schedule_cron, execution.finished_at)
        task.save(update_fields=["status", "finished_at", "last_run_at", "next_run_at", "update_time"])

        ProbeJob.objects.filter(
            batch_execution=execution,
            status__in=[ProbeJob.STATUS_QUEUED, ProbeJob.STATUS_PUBLISHED, ProbeJob.STATUS_RUNNING],
        ).update(
            status=ProbeJob.STATUS_CANCELLED,
            finished_at=now,
            leased_until=None,
            last_error="manual_stop",
        )
        if execution.worker_task_id:
            current_app.control.revoke(execution.worker_task_id, terminate=False)

        execution.refresh_from_db()
        return Response(build_batch_execution_payload(execution))


class BatchExecutionResultsAPIView(BatchAccessMixin, BaseNetProbeAPIView):
    def get(self, request, pk):
        execution = self.get_batch_execution(pk)
        self.ensure_batch_execution_access(request, execution)
        serializer = BatchResultsQuerySerializer(data=request.query_params)
        serializer.is_valid(raise_exception=True)
        return Response(build_batch_results_payload(execution, serializer.validated_data))


class BatchResultDetailAPIView(BatchAccessMixin, BaseNetProbeAPIView):
    def get(self, request, pk):
        result = self.get_batch_result(pk)
        self.ensure_batch_result_access(request, result)
        return Response(build_batch_result_detail_payload(result))


class BatchTaskExecutionsAPIView(BatchAccessMixin, BaseNetProbeAPIView):
    def get(self, request, pk):
        task = self.get_batch_task(pk)
        self.ensure_batch_task_access(request, task)
        return Response({"results": build_batch_task_executions_payload(task)})


class ProbeAgentRegisterAPIView(APIView):
    authentication_classes = ()
    permission_classes = ()

    def post(self, request):
        fingerprint, subject = get_proxy_client_certificate(request)
        serializer = ProbeAgentRegisterSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data
        now = timezone.now()

        region_code = data.get("region") or (normalize_region_codes([], limit=1) or [""])[0]
        region = NetProbeRegion.objects.filter(code=region_code).first() or NetProbeRegion.objects.filter(
            is_active=True
        ).order_by("display_order", "id").first()
        agent_code = data["agent_code"]
        node_code = "probe-%s" % agent_code
        broker_client_id = data.get("broker_client_id") or "probe-%s" % agent_code
        node, _ = NetProbeNode.objects.update_or_create(
            code=node_code,
            defaults={
                "region": region,
                "name": node_code,
                "queue_name": "mqtt:%s" % agent_code,
                "transport": NODE_TRANSPORT_MQTT,
                "host": data.get("host", ""),
                "public_ip": data.get("public_ip"),
                "status": NetProbeNode.STATUS_ONLINE,
                "last_heartbeat": now,
                "is_default": False,
                "is_schedulable": True,
                "agent_ref": agent_code,
                "broker_client_id": broker_client_id,
                "capabilities_text": json.dumps(data.get("capabilities") or [], ensure_ascii=False),
            },
        )
        agent, created = ProbeAgent.objects.get_or_create(
            code=agent_code,
            defaults={
                "node": node,
                "runtime": data.get("runtime", ""),
                "version": data.get("version", ""),
                "broker_client_id": broker_client_id,
                "certificate_fingerprint": fingerprint,
                "certificate_subject": subject,
                "status": AGENT_STATUS_ONLINE,
                "capabilities_text": json.dumps(data.get("capabilities") or [], ensure_ascii=False),
                "runtime_meta_text": json.dumps(data.get("runtime_meta") or {}, ensure_ascii=False),
                "last_seen_at": now,
                "last_event_at": now,
            },
        )
        if not created:
            agent.node = node
            agent.runtime = data.get("runtime", agent.runtime)
            agent.version = data.get("version", agent.version)
            agent.broker_client_id = broker_client_id
            agent.certificate_fingerprint = fingerprint
            agent.certificate_subject = subject
            agent.status = AGENT_STATUS_ONLINE if agent.is_enabled else AGENT_STATUS_DISABLED
            agent.set_capabilities(data.get("capabilities") or agent.capabilities)
            agent.set_runtime_meta(data.get("runtime_meta") or agent.runtime_meta)
            agent.last_seen_at = now
            agent.last_event_at = now
            agent.save()

        node.agent_ref = agent.code
        node.broker_client_id = agent.broker_client_id
        node.status = NetProbeNode.STATUS_ONLINE if agent.is_enabled else NetProbeNode.STATUS_OFFLINE
        node.last_heartbeat = now
        node.save(update_fields=["agent_ref", "broker_client_id", "status", "last_heartbeat", "update_time"])
        return Response(build_agent_register_response(agent))


class ProbeAgentListAPIView(BaseNetProbeAPIView):
    def get(self, request):
        ensure_login(request)
        return Response({"results": build_agents_payload()})


class ProbeAgentDetailAPIView(BaseNetProbeAPIView):
    def get_object(self, pk):
        try:
            return ProbeAgent.objects.select_related("node", "node__region").get(pk=pk)
        except ProbeAgent.DoesNotExist:
            raise ValidationError("探针不存在")

    def patch(self, request, pk):
        ensure_login(request)
        agent = self.get_object(pk)
        serializer = ProbeAgentUpdateSerializer(data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data

        if "is_enabled" in data:
            agent.is_enabled = data["is_enabled"]
            agent.status = AGENT_STATUS_ONLINE if agent.is_enabled else AGENT_STATUS_DISABLED
        if "status" in data:
            agent.status = data["status"]
        if "region_code" in data or "node_name" in data or "is_schedulable" in data:
            node = agent.node
            if node:
                if "region_code" in data:
                    node.region = NetProbeRegion.objects.filter(code=data["region_code"]).first() if data["region_code"] else None
                if "node_name" in data:
                    node.name = data["node_name"] or node.name
                if "is_schedulable" in data:
                    node.is_schedulable = data["is_schedulable"]
                node.save()
        agent.save()
        return Response(build_agent_payload(agent))


class DnsServiceQualityAPIView(BaseNetProbeAPIView):
    def get(self, request):
        environment = str(request.query_params.get("environment") or "prod").strip()
        window_hours = int(request.query_params.get("window_hours") or 24)
        return Response(evaluate_dns_service_quality(environment=environment, window_hours=window_hours))


class DnsTrafficAnomalyAPIView(BaseNetProbeAPIView):
    def get(self, request):
        environment = str(request.query_params.get("environment") or "prod").strip()
        window_hours = int(request.query_params.get("window_hours") or 24)
        z_threshold = float(request.query_params.get("z_threshold") or 3.0)
        return Response(detect_dns_traffic_anomalies(environment=environment, window_hours=window_hours, z_threshold=z_threshold))


class PassiveMeasurementFusionAPIView(BaseNetProbeAPIView):
    def post(self, request):
        events = request.data.get("events") if isinstance(request.data, dict) else None
        if not isinstance(events, list):
            raise ValidationError("events 需为数组")
        salt = str(request.data.get("salt") or "")
        max_events = int(request.data.get("max_events") or 1000)
        return Response(fuse_distributed_events(events, salt=salt, max_events=max_events))
