import re
import json
from urllib.parse import urlparse

from rest_framework import serializers

from netprobe.models import NetProbeBatchResult, NetProbeBatchTask, NetProbeRegion, NetProbeTask, ProbeAgent
from netprobe.services.batch import BATCH_MAX_FILE_SIZE, BATCH_PROTOCOLS, clean_batch_options
from netprobe.services.executors import clean_dns_probe_options
from netprobe.services.scheduling import normalize_region_codes


IPV4_RE = re.compile(
    r"^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$"
)
DOMAIN_RE = re.compile(
    r"^(?!:\/\/)(?:(?!-)(?:[a-zA-Z0-9-]{1,63}\.)+(?:[a-zA-Z]{2,63}|xn--[a-zA-Z0-9\-]{2,59}))$"
)


def validate_cron_expression(expr):
    parts = expr.split()
    if len(parts) != 5:
        raise serializers.ValidationError("cron 表达式必须包含 5 段")
    for part in parts:
        if not part:
            raise serializers.ValidationError("cron 表达式不能为空")
    return expr


class TaskCreateSerializer(serializers.Serializer):
    mode = serializers.ChoiceField(choices=NetProbeTask.MODE_CHOICES)
    protocol = serializers.ChoiceField(choices=NetProbeTask.PROTOCOL_CHOICES)
    target = serializers.CharField(max_length=255)
    target_display = serializers.CharField(max_length=255, required=False, allow_blank=True)
    regions = serializers.ListField(child=serializers.CharField(max_length=32), required=False, allow_empty=False)
    options = serializers.DictField(required=False)
    schedule = serializers.CharField(required=False, allow_blank=True)

    def validate_target(self, value):
        target = value.strip()
        if not target:
            raise serializers.ValidationError("目标不能为空")
        return target

    def validate_regions(self, value):
        active_codes = set(NetProbeRegion.objects.filter(is_active=True).values_list("code", flat=True))
        invalid = [code for code in value if code not in active_codes]
        if invalid:
            raise serializers.ValidationError("无效地区: %s" % ",".join(invalid))
        return value

    def validate(self, attrs):
        attrs["options"] = attrs.get("options") or {}
        attrs["target_display"] = attrs.get("target_display") or attrs["target"]

        active_regions = list(NetProbeRegion.objects.filter(is_active=True).order_by("display_order").values_list("code", flat=True))
        if not attrs.get("regions"):
            attrs["regions"] = normalize_region_codes([], limit=1) or active_regions[:1]
        if not attrs["regions"]:
            raise serializers.ValidationError({"regions": "当前没有可用地区"})

        if attrs["mode"] == NetProbeTask.MODE_SCHEDULE:
            schedule = attrs.get("schedule", "").strip()
            if not schedule:
                raise serializers.ValidationError({"schedule": "定时任务必须提供 cron"})
            attrs["schedule"] = validate_cron_expression(schedule)
        else:
            attrs["schedule"] = ""

        protocol = attrs["protocol"]
        target = attrs["target"]
        parsed = urlparse(target)
        if protocol != NetProbeTask.PROTOCOL_HTTP and parsed.scheme and parsed.hostname:
            target = parsed.hostname
            attrs["target"] = target
        if protocol == NetProbeTask.PROTOCOL_HTTP:
            if not target.startswith(("http://", "https://")):
                attrs["target"] = "https://" + target
        elif protocol in (
            NetProbeTask.PROTOCOL_PING,
            NetProbeTask.PROTOCOL_MTR,
            NetProbeTask.PROTOCOL_TRACEROUTE,
        ):
            if not (IPV4_RE.match(target) or DOMAIN_RE.match(target.rstrip("."))):
                raise serializers.ValidationError({"target": "目标必须是域名或 IPv4"})
        elif protocol == NetProbeTask.PROTOCOL_DNS:
            if not DOMAIN_RE.match(target.rstrip(".")):
                raise serializers.ValidationError({"target": "DNS 目标必须是合法域名"})
            try:
                attrs["options"] = clean_dns_probe_options(target, attrs["options"])
            except ValueError as exc:
                raise serializers.ValidationError({"options": str(exc)})

        return attrs


class TaskUpdateSerializer(serializers.Serializer):
    target = serializers.CharField(max_length=255, required=False)
    target_display = serializers.CharField(max_length=255, required=False, allow_blank=True)
    regions = serializers.ListField(child=serializers.CharField(max_length=32), required=False, allow_empty=False)
    options = serializers.DictField(required=False)
    schedule = serializers.CharField(required=False, allow_blank=True)
    is_enabled = serializers.BooleanField(required=False)

    def validate_regions(self, value):
        active_codes = set(NetProbeRegion.objects.filter(is_active=True).values_list("code", flat=True))
        invalid = [code for code in value if code not in active_codes]
        if invalid:
            raise serializers.ValidationError("无效地区: %s" % ",".join(invalid))
        return value

    def validate_schedule(self, value):
        if value:
            return validate_cron_expression(value.strip())
        return value


class TaskListQuerySerializer(serializers.Serializer):
    mode = serializers.ChoiceField(choices=NetProbeTask.MODE_CHOICES, required=False)
    protocol = serializers.ChoiceField(choices=NetProbeTask.PROTOCOL_CHOICES, required=False)
    page = serializers.IntegerField(required=False, min_value=1)
    size = serializers.IntegerField(required=False, min_value=1, max_value=100)


class BatchTaskCreateSerializer(serializers.Serializer):
    mode = serializers.ChoiceField(choices=NetProbeBatchTask.MODE_CHOICES, required=False, default=NetProbeBatchTask.MODE_ONCE)
    protocol = serializers.ChoiceField(choices=NetProbeBatchTask.PROTOCOL_CHOICES)
    input_mode = serializers.ChoiceField(choices=(("text", "文本"), ("file", "文件")))
    regions = serializers.ListField(child=serializers.CharField(max_length=32), required=False, allow_empty=False)
    targets_text = serializers.CharField(required=False, allow_blank=True)
    file = serializers.FileField(required=False)
    options = serializers.CharField(required=False, allow_blank=True)
    schedule = serializers.CharField(required=False, allow_blank=True)

    def validate_regions(self, value):
        active_codes = set(NetProbeRegion.objects.filter(is_active=True).values_list("code", flat=True))
        invalid = [code for code in value if code not in active_codes]
        if invalid:
            raise serializers.ValidationError("无效地区: %s" % ",".join(invalid))
        return value

    def validate(self, attrs):
        attrs["regions"] = normalize_region_codes(attrs.get("regions"))
        if not attrs["regions"]:
            raise serializers.ValidationError({"regions": "至少选择一个地区"})
        if attrs["mode"] == NetProbeBatchTask.MODE_SCHEDULE:
            schedule = (attrs.get("schedule") or "").strip()
            if not schedule:
                raise serializers.ValidationError({"schedule": "定时任务必须提供 cron"})
            attrs["schedule"] = validate_cron_expression(schedule)
        else:
            attrs["schedule"] = ""
        input_mode = attrs["input_mode"]
        if input_mode == "text" and not (attrs.get("targets_text") or "").strip():
            raise serializers.ValidationError({"targets_text": "请输入域名列表"})
        if input_mode == "file":
            file_obj = attrs.get("file")
            if not file_obj:
                raise serializers.ValidationError({"file": "请上传 txt/csv 文件"})
            if file_obj.size > BATCH_MAX_FILE_SIZE:
                raise serializers.ValidationError({"file": "上传文件不能超过 2 MB"})

        raw_options = attrs.get("options", "")
        parsed_options = {}
        if isinstance(raw_options, dict):
            parsed_options = raw_options
        elif raw_options:
            try:
                parsed_options = json.loads(raw_options)
            except ValueError:
                raise serializers.ValidationError({"options": "options 必须是合法 JSON"})
        attrs["options"] = clean_batch_options(attrs["protocol"], parsed_options)
        return attrs


class BatchTaskListQuerySerializer(serializers.Serializer):
    mode = serializers.ChoiceField(choices=NetProbeBatchTask.MODE_CHOICES, required=False)
    protocol = serializers.ChoiceField(choices=NetProbeBatchTask.PROTOCOL_CHOICES, required=False)
    page = serializers.IntegerField(required=False, min_value=1, default=1)
    size = serializers.IntegerField(required=False, min_value=1, max_value=100, default=20)
    start_date = serializers.DateField(required=False)
    end_date = serializers.DateField(required=False)

    def validate(self, attrs):
        start_date = attrs.get("start_date")
        end_date = attrs.get("end_date")
        if start_date and end_date and start_date > end_date:
            raise serializers.ValidationError({"end_date": "结束日期不能早于开始日期"})
        return attrs


class BatchTaskUpdateSerializer(serializers.Serializer):
    protocol = serializers.ChoiceField(choices=NetProbeBatchTask.PROTOCOL_CHOICES, required=False)
    input_mode = serializers.ChoiceField(choices=(("text", "文本"), ("file", "文件")), required=False)
    regions = serializers.ListField(child=serializers.CharField(max_length=32), required=False, allow_empty=False)
    targets_text = serializers.CharField(required=False, allow_blank=True)
    file = serializers.FileField(required=False)
    options = serializers.CharField(required=False, allow_blank=True)
    schedule = serializers.CharField(required=False, allow_blank=True)
    is_enabled = serializers.BooleanField(required=False)

    def validate_regions(self, value):
        active_codes = set(NetProbeRegion.objects.filter(is_active=True).values_list("code", flat=True))
        invalid = [code for code in value if code not in active_codes]
        if invalid:
            raise serializers.ValidationError("无效地区: %s" % ",".join(invalid))
        return value

    def validate(self, attrs):
        if "schedule" in attrs:
            schedule = (attrs.get("schedule") or "").strip()
            if not schedule:
                raise serializers.ValidationError({"schedule": "定时任务必须提供 cron"})
            attrs["schedule"] = validate_cron_expression(schedule)
        if "regions" in attrs:
            attrs["regions"] = normalize_region_codes(attrs.get("regions"))
            if not attrs["regions"]:
                raise serializers.ValidationError({"regions": "至少选择一个地区"})
        if attrs.get("input_mode") == "file":
            file_obj = attrs.get("file")
            if not file_obj:
                raise serializers.ValidationError({"file": "请上传 txt/csv 文件"})
            if file_obj.size > BATCH_MAX_FILE_SIZE:
                raise serializers.ValidationError({"file": "上传文件不能超过 2 MB"})
        raw_options = attrs.get("options", None)
        if raw_options is not None:
            parsed_options = {}
            if isinstance(raw_options, dict):
                parsed_options = raw_options
            elif raw_options:
                try:
                    parsed_options = json.loads(raw_options)
                except ValueError:
                    raise serializers.ValidationError({"options": "options 必须是合法 JSON"})
            attrs["options"] = parsed_options
        return attrs


class BatchResultsQuerySerializer(serializers.Serializer):
    page = serializers.IntegerField(required=False, min_value=1, default=1)
    size = serializers.IntegerField(required=False, min_value=1, max_value=100, default=20)
    status = serializers.ChoiceField(choices=NetProbeBatchResult.STATUS_CHOICES, required=False)
    protocol = serializers.ChoiceField(
        choices=tuple((item, item.upper()) for item in BATCH_PROTOCOLS),
        required=False,
    )
    result_code = serializers.CharField(required=False, allow_blank=True)
    keyword = serializers.CharField(required=False, allow_blank=True)
    sort = serializers.ChoiceField(
        choices=(("latest", "最新"), ("latency_desc", "延迟降序"), ("latency_asc", "延迟升序")),
        required=False,
    )


class PassiveAlertsQuerySerializer(serializers.Serializer):
    window = serializers.ChoiceField(
        choices=(("1h", "最近 1 小时"), ("24h", "最近 24 小时"), ("7d", "最近 7 天")),
        required=False,
        default="24h",
    )
    start = serializers.DateTimeField(required=False)
    end = serializers.DateTimeField(required=False)
    alert_type = serializers.CharField(required=False, allow_blank=True, max_length=80)
    keyword = serializers.CharField(required=False, allow_blank=True, max_length=255)
    page = serializers.IntegerField(required=False, min_value=1, default=1)
    size = serializers.IntegerField(required=False, min_value=1, max_value=100, default=20)
    preset = serializers.CharField(required=False, allow_blank=True, max_length=32)

    def validate(self, attrs):
        start = attrs.get("start")
        end = attrs.get("end")
        if start and end and start > end:
            raise serializers.ValidationError({"end": "结束时间不能早于开始时间"})
        attrs["alert_type"] = (attrs.get("alert_type") or "").strip()
        attrs["keyword"] = (attrs.get("keyword") or "").strip()
        attrs["preset"] = (attrs.get("preset") or "").strip()
        return attrs


class ProbeAgentRegisterSerializer(serializers.Serializer):
    agent_code = serializers.CharField(max_length=64)
    version = serializers.CharField(max_length=64, required=False, allow_blank=True)
    region = serializers.CharField(max_length=32, required=False, allow_blank=True)
    capabilities = serializers.ListField(child=serializers.CharField(max_length=32), required=False)
    runtime = serializers.CharField(max_length=64, required=False, allow_blank=True)
    runtime_meta = serializers.DictField(required=False)
    public_ip = serializers.IPAddressField(required=False, allow_null=True)
    host = serializers.CharField(max_length=128, required=False, allow_blank=True)
    broker_client_id = serializers.CharField(max_length=128, required=False, allow_blank=True)

    def validate_region(self, value):
        if not value:
            return value
        if not NetProbeRegion.objects.filter(code=value, is_active=True).exists():
            raise serializers.ValidationError("无效地区编码")
        return value


class ProbeAgentUpdateSerializer(serializers.Serializer):
    is_enabled = serializers.BooleanField(required=False)
    status = serializers.ChoiceField(choices=ProbeAgent._meta.get_field("status").choices, required=False)
    region_code = serializers.CharField(max_length=32, required=False, allow_blank=True)
    node_name = serializers.CharField(max_length=64, required=False, allow_blank=True)
    is_schedulable = serializers.BooleanField(required=False)

    def validate_region_code(self, value):
        if not value:
            return value
        if not NetProbeRegion.objects.filter(code=value, is_active=True).exists():
            raise serializers.ValidationError("无效地区编码")
        return value
