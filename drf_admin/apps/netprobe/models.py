import json
import uuid

from django.conf import settings
from django.db import models

from drf_admin.utils.models import BaseModel
from netprobe.constants import (
    AGENT_STATUS_CHOICES,
    AGENT_STATUS_DISABLED,
    AGENT_STATUS_OFFLINE,
    NODE_TRANSPORT_CHOICES,
    NODE_TRANSPORT_LOCAL,
    PROBE_JOB_KIND_CHOICES,
    PROBE_JOB_KIND_SINGLE,
    PROBE_JOB_STATUS_CHOICES,
    PROBE_JOB_STATUS_QUEUED,
    PROBE_PROTOCOLS,
    PROBE_STEP_STATUS_CHOICES,
    PROBE_STEP_STATUS_PENDING,
    PROTOCOL_ALL,
    PROTOCOL_DNS,
    PROTOCOL_HTTP,
    PROTOCOL_MTR,
    PROTOCOL_PING,
    PROTOCOL_TRACEROUTE,
)


class JsonTextMixin:
    @staticmethod
    def dumps(value, default):
        if value is None:
            value = default
        return json.dumps(value, ensure_ascii=False)

    @staticmethod
    def loads(value, default):
        if not value:
            return default
        try:
            return json.loads(value)
        except (TypeError, ValueError):
            return default


class NetProbeRegion(BaseModel):
    code = models.CharField(max_length=32, unique=True, verbose_name="地区编码")
    name = models.CharField(max_length=64, verbose_name="地区名称")
    display_order = models.PositiveIntegerField(default=0, verbose_name="排序")
    is_active = models.BooleanField(default=True, verbose_name="启用状态")
    map_lng = models.FloatField(verbose_name="地图经度")
    map_lat = models.FloatField(verbose_name="地图纬度")

    class Meta:
        db_table = "netprobe_region"
        ordering = ("display_order", "id")
        verbose_name = "拨测地区"
        verbose_name_plural = verbose_name

    def __str__(self):
        return self.name


class NetProbeNode(BaseModel, JsonTextMixin):
    STATUS_ONLINE = "online"
    STATUS_OFFLINE = "offline"
    STATUS_MAINTENANCE = "maintenance"
    STATUS_CHOICES = (
        (STATUS_ONLINE, "在线"),
        (STATUS_OFFLINE, "离线"),
        (STATUS_MAINTENANCE, "维护"),
    )

    region = models.ForeignKey("NetProbeRegion", null=True, blank=True, on_delete=models.SET_NULL,
                               related_name="nodes", verbose_name="所属地区")
    code = models.CharField(max_length=64, unique=True, verbose_name="节点编码")
    name = models.CharField(max_length=64, verbose_name="节点名称")
    queue_name = models.CharField(max_length=128, verbose_name="队列名称")
    transport = models.CharField(
        max_length=16,
        choices=NODE_TRANSPORT_CHOICES,
        default=NODE_TRANSPORT_LOCAL,
        verbose_name="传输方式",
    )
    host = models.CharField(max_length=128, blank=True, default="", verbose_name="节点主机")
    public_ip = models.GenericIPAddressField(null=True, blank=True, verbose_name="公网 IP")
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default=STATUS_OFFLINE, verbose_name="状态")
    capabilities_text = models.TextField(default="[]", verbose_name="能力")
    last_heartbeat = models.DateTimeField(null=True, blank=True, verbose_name="最后心跳")
    is_default = models.BooleanField(default=False, verbose_name="默认节点")
    is_schedulable = models.BooleanField(default=True, verbose_name="允许调度")
    agent_ref = models.CharField(max_length=64, blank=True, default="", verbose_name="关联探针")
    broker_client_id = models.CharField(max_length=128, blank=True, default="", verbose_name="Broker 客户端 ID")

    class Meta:
        db_table = "netprobe_node"
        ordering = ("-is_default", "code")
        verbose_name = "拨测节点"
        verbose_name_plural = verbose_name

    def __str__(self):
        return self.name

    @property
    def capabilities(self):
        return self.loads(self.capabilities_text, [])

    def set_capabilities(self, value):
        self.capabilities_text = self.dumps(value, [])


class NetProbeTask(BaseModel, JsonTextMixin):
    MODE_ONCE = "once"
    MODE_SCHEDULE = "schedule"
    MODE_CHOICES = (
        (MODE_ONCE, "单次拨测"),
        (MODE_SCHEDULE, "定时监控"),
    )

    PROTOCOL_HTTP = PROTOCOL_HTTP
    PROTOCOL_PING = PROTOCOL_PING
    PROTOCOL_DNS = PROTOCOL_DNS
    PROTOCOL_MTR = PROTOCOL_MTR
    PROTOCOL_TRACEROUTE = PROTOCOL_TRACEROUTE
    PROTOCOL_CHOICES = (
        (PROTOCOL_HTTP, "HTTP"),
        (PROTOCOL_PING, "PING"),
        (PROTOCOL_DNS, "DNS"),
        (PROTOCOL_MTR, "MTR"),
        (PROTOCOL_TRACEROUTE, "Traceroute"),
    )

    STATUS_DRAFT = "draft"
    STATUS_PENDING = "pending"
    STATUS_RUNNING = "running"
    STATUS_SUCCESS = "success"
    STATUS_PARTIAL = "partial"
    STATUS_FAILED = "failed"
    STATUS_DISABLED = "disabled"
    STATUS_CHOICES = (
        (STATUS_DRAFT, "草稿"),
        (STATUS_PENDING, "待执行"),
        (STATUS_RUNNING, "执行中"),
        (STATUS_SUCCESS, "成功"),
        (STATUS_PARTIAL, "部分成功"),
        (STATUS_FAILED, "失败"),
        (STATUS_DISABLED, "已停用"),
    )

    SOURCE_PUBLIC = "public"
    SOURCE_USER = "user"
    SOURCE_CHOICES = (
        (SOURCE_PUBLIC, "公网"),
        (SOURCE_USER, "用户"),
    )

    task_no = models.CharField(max_length=36, unique=True, default="", verbose_name="任务编号")
    mode = models.CharField(max_length=16, choices=MODE_CHOICES, verbose_name="任务模式")
    protocol = models.CharField(max_length=16, choices=PROTOCOL_CHOICES, verbose_name="拨测协议")
    target = models.CharField(max_length=255, verbose_name="目标")
    target_display = models.CharField(max_length=255, blank=True, default="", verbose_name="展示目标")
    region_codes_text = models.TextField(default="[]", verbose_name="地区列表")
    options_text = models.TextField(default="{}", verbose_name="选项")
    schedule_cron = models.CharField(max_length=64, blank=True, default="", verbose_name="Cron")
    is_enabled = models.BooleanField(default=True, verbose_name="启用状态")
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="netprobe_tasks", verbose_name="创建人")
    client_ip = models.GenericIPAddressField(null=True, blank=True, verbose_name="来源 IP")
    source = models.CharField(max_length=16, choices=SOURCE_CHOICES, default=SOURCE_PUBLIC, verbose_name="来源")
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default=STATUS_PENDING, verbose_name="状态")
    last_run_at = models.DateTimeField(null=True, blank=True, verbose_name="最后执行时间")
    next_run_at = models.DateTimeField(null=True, blank=True, verbose_name="下次执行时间")
    scheduler_ref = models.CharField(max_length=128, blank=True, default="", verbose_name="调度引用")

    class Meta:
        db_table = "netprobe_task"
        ordering = ("-id",)
        verbose_name = "拨测任务"
        verbose_name_plural = verbose_name
        indexes = [
            models.Index(fields=["task_no"]),
            models.Index(fields=["protocol"]),
            models.Index(fields=["status"]),
            models.Index(fields=["created_by"]),
            models.Index(fields=["next_run_at"]),
        ]

    def __str__(self):
        return self.task_no or self.target

    def save(self, *args, **kwargs):
        if not self.task_no:
            self.task_no = "nptask-" + uuid.uuid4().hex[:24]
        if not self.target_display:
            self.target_display = self.target
        super().save(*args, **kwargs)

    @property
    def region_codes(self):
        return self.loads(self.region_codes_text, [])

    def set_region_codes(self, value):
        self.region_codes_text = self.dumps(value, [])

    @property
    def options(self):
        return self.loads(self.options_text, {})

    def set_options(self, value):
        self.options_text = self.dumps(value, {})


class NetProbeExecution(BaseModel):
    TRIGGER_MANUAL = "manual"
    TRIGGER_SCHEDULE = "schedule"
    TRIGGER_RETRY = "retry"
    TRIGGER_CHOICES = (
        (TRIGGER_MANUAL, "手动"),
        (TRIGGER_SCHEDULE, "定时"),
        (TRIGGER_RETRY, "重试"),
    )

    STATUS_PENDING = "pending"
    STATUS_RUNNING = "running"
    STATUS_SUCCESS = "success"
    STATUS_PARTIAL = "partial"
    STATUS_FAILED = "failed"
    STATUS_CHOICES = (
        (STATUS_PENDING, "待执行"),
        (STATUS_RUNNING, "执行中"),
        (STATUS_SUCCESS, "成功"),
        (STATUS_PARTIAL, "部分成功"),
        (STATUS_FAILED, "失败"),
    )

    task = models.ForeignKey("NetProbeTask", on_delete=models.CASCADE, related_name="executions", verbose_name="任务")
    execution_no = models.CharField(max_length=36, unique=True, default="", verbose_name="执行编号")
    trigger_type = models.CharField(max_length=16, choices=TRIGGER_CHOICES, verbose_name="触发方式")
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default=STATUS_PENDING, verbose_name="状态")
    planned_at = models.DateTimeField(null=True, blank=True, verbose_name="计划执行时间")
    started_at = models.DateTimeField(null=True, blank=True, verbose_name="开始时间")
    finished_at = models.DateTimeField(null=True, blank=True, verbose_name="结束时间")
    success_region_count = models.PositiveIntegerField(default=0, verbose_name="成功地区数")
    total_region_count = models.PositiveIntegerField(default=0, verbose_name="总地区数")
    availability_ratio = models.FloatField(default=0, verbose_name="可用率")
    summary_message = models.CharField(max_length=255, blank=True, default="", verbose_name="摘要")

    class Meta:
        db_table = "netprobe_execution"
        ordering = ("-id",)
        verbose_name = "拨测执行"
        verbose_name_plural = verbose_name

    def __str__(self):
        return self.execution_no or str(self.id)

    def save(self, *args, **kwargs):
        if not self.execution_no:
            self.execution_no = "npexec-" + uuid.uuid4().hex[:24]
        super().save(*args, **kwargs)


class NetProbeExecutionRegion(BaseModel, JsonTextMixin):
    STATUS_PENDING = "pending"
    STATUS_RUNNING = "running"
    STATUS_SUCCESS = "success"
    STATUS_FAILED = "failed"
    STATUS_CHOICES = (
        (STATUS_PENDING, "待执行"),
        (STATUS_RUNNING, "执行中"),
        (STATUS_SUCCESS, "成功"),
        (STATUS_FAILED, "失败"),
    )

    execution = models.ForeignKey("NetProbeExecution", on_delete=models.CASCADE, related_name="region_results",
                                  verbose_name="执行")
    region = models.ForeignKey("NetProbeRegion", on_delete=models.CASCADE, related_name="execution_results",
                               verbose_name="地区")
    node = models.ForeignKey("NetProbeNode", null=True, blank=True, on_delete=models.SET_NULL,
                             related_name="execution_results", verbose_name="节点")
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default=STATUS_PENDING, verbose_name="状态")
    success = models.BooleanField(default=False, verbose_name="成功")
    resolved_target = models.CharField(max_length=1024, blank=True, default="", verbose_name="解析后的目标")
    latency_ms = models.FloatField(null=True, blank=True, verbose_name="耗时")
    started_at = models.DateTimeField(null=True, blank=True, verbose_name="开始时间")
    finished_at = models.DateTimeField(null=True, blank=True, verbose_name="结束时间")
    error_code = models.CharField(max_length=64, blank=True, default="", verbose_name="错误码")
    error_message = models.CharField(max_length=255, blank=True, default="", verbose_name="错误信息")
    raw_payload_text = models.TextField(default="{}", verbose_name="原始载荷")

    class Meta:
        db_table = "netprobe_execution_region"
        ordering = ("id",)
        verbose_name = "地区执行结果"
        verbose_name_plural = verbose_name
        indexes = [
            models.Index(fields=["execution", "region"]),
        ]

    def __str__(self):
        return "%s-%s" % (self.execution_id, self.region_id)

    @property
    def raw_payload(self):
        return self.loads(self.raw_payload_text, {})

    def set_raw_payload(self, value):
        self.raw_payload_text = self.dumps(value, {})


class NetProbeHttpResult(BaseModel, JsonTextMixin):
    execution_region = models.OneToOneField("NetProbeExecutionRegion", on_delete=models.CASCADE,
                                            related_name="http_result", verbose_name="地区执行")
    url = models.CharField(max_length=512, verbose_name="请求地址")
    method = models.CharField(max_length=16, default="GET", verbose_name="方法")
    http_status = models.IntegerField(null=True, blank=True, verbose_name="HTTP 状态码")
    dns_ms = models.FloatField(null=True, blank=True, verbose_name="DNS 耗时")
    connect_ms = models.FloatField(null=True, blank=True, verbose_name="连接耗时")
    ttfb_ms = models.FloatField(null=True, blank=True, verbose_name="TTFB")
    total_ms = models.FloatField(null=True, blank=True, verbose_name="总耗时")
    redirect_count = models.PositiveIntegerField(default=0, verbose_name="跳转次数")
    body_size = models.PositiveIntegerField(default=0, verbose_name="响应体大小")
    response_headers_text = models.TextField(default="{}", verbose_name="响应头")
    tls_info_text = models.TextField(default="{}", verbose_name="TLS 信息")

    class Meta:
        db_table = "netprobe_http_result"
        verbose_name = "HTTP 拨测结果"
        verbose_name_plural = verbose_name


class NetProbePingResult(BaseModel):
    execution_region = models.OneToOneField("NetProbeExecutionRegion", on_delete=models.CASCADE,
                                            related_name="ping_result", verbose_name="地区执行")
    sent_count = models.PositiveIntegerField(default=0, verbose_name="发包数")
    recv_count = models.PositiveIntegerField(default=0, verbose_name="收包数")
    loss_pct = models.FloatField(default=0, verbose_name="丢包率")
    min_ms = models.FloatField(null=True, blank=True, verbose_name="最小延迟")
    avg_ms = models.FloatField(null=True, blank=True, verbose_name="平均延迟")
    max_ms = models.FloatField(null=True, blank=True, verbose_name="最大延迟")
    mdev_ms = models.FloatField(null=True, blank=True, verbose_name="抖动")
    ttl = models.IntegerField(null=True, blank=True, verbose_name="TTL")
    raw_output_text = models.TextField(default="", verbose_name="原始输出")

    class Meta:
        db_table = "netprobe_ping_result"
        verbose_name = "PING 拨测结果"
        verbose_name_plural = verbose_name


class NetProbeDnsResult(BaseModel, JsonTextMixin):
    execution_region = models.OneToOneField("NetProbeExecutionRegion", on_delete=models.CASCADE,
                                            related_name="dns_result", verbose_name="地区执行")
    resolver_ip = models.CharField(max_length=64, blank=True, default="", verbose_name="解析器 IP")
    record_type = models.CharField(max_length=16, default="A", verbose_name="记录类型")
    rcode = models.CharField(max_length=32, blank=True, default="", verbose_name="返回码")
    query_ms = models.FloatField(null=True, blank=True, verbose_name="查询耗时")
    answers_text = models.TextField(default="[]", verbose_name="答案")
    authority_text = models.TextField(default="[]", verbose_name="权威区")
    additional_text = models.TextField(default="[]", verbose_name="附加区")
    resolved_ips_text = models.TextField(default="[]", verbose_name="解析 IP")
    cname_chain_text = models.TextField(default="[]", verbose_name="CNAME 链")

    class Meta:
        db_table = "netprobe_dns_result"
        verbose_name = "DNS 拨测结果"
        verbose_name_plural = verbose_name


class NetProbeMtrResult(BaseModel, JsonTextMixin):
    execution_region = models.OneToOneField("NetProbeExecutionRegion", on_delete=models.CASCADE,
                                            related_name="mtr_result", verbose_name="地区执行")
    max_hops = models.PositiveIntegerField(default=0, verbose_name="最大跳数")
    probe_count = models.PositiveIntegerField(default=0, verbose_name="探测次数")
    hop_count = models.PositiveIntegerField(default=0, verbose_name="跳数")
    destination_reached = models.BooleanField(default=False, verbose_name="到达目标")
    packet_loss_pct = models.FloatField(default=0, verbose_name="丢包率")
    best_latency_ms = models.FloatField(null=True, blank=True, verbose_name="最优延迟")
    avg_latency_ms = models.FloatField(null=True, blank=True, verbose_name="平均延迟")
    worst_latency_ms = models.FloatField(null=True, blank=True, verbose_name="最差延迟")
    jitter_ms = models.FloatField(null=True, blank=True, verbose_name="抖动")
    hops_text = models.TextField(default="[]", verbose_name="路径跳点")
    raw_output_text = models.TextField(default="", verbose_name="原始输出")

    class Meta:
        db_table = "netprobe_mtr_result"
        verbose_name = "MTR 拨测结果"
        verbose_name_plural = verbose_name


class NetProbeTracerouteResult(BaseModel, JsonTextMixin):
    execution_region = models.OneToOneField("NetProbeExecutionRegion", on_delete=models.CASCADE,
                                            related_name="traceroute_result", verbose_name="地区执行")
    max_hops = models.PositiveIntegerField(default=0, verbose_name="最大跳数")
    query_count = models.PositiveIntegerField(default=0, verbose_name="每跳探测次数")
    hop_count = models.PositiveIntegerField(default=0, verbose_name="跳数")
    destination_reached = models.BooleanField(default=False, verbose_name="到达目标")
    resolved_ip = models.CharField(max_length=64, blank=True, default="", verbose_name="目标 IP")
    hops_text = models.TextField(default="[]", verbose_name="路径跳点")
    raw_output_text = models.TextField(default="", verbose_name="原始输出")

    class Meta:
        db_table = "netprobe_traceroute_result"
        verbose_name = "Traceroute 拨测结果"
        verbose_name_plural = verbose_name


class NetProbeDailyMetric(BaseModel, JsonTextMixin):
    task = models.ForeignKey("NetProbeTask", on_delete=models.CASCADE, related_name="daily_metrics", verbose_name="任务")
    protocol = models.CharField(max_length=16, choices=NetProbeTask.PROTOCOL_CHOICES, verbose_name="协议")
    region = models.ForeignKey("NetProbeRegion", on_delete=models.CASCADE, related_name="daily_metrics",
                               verbose_name="地区")
    metric_date = models.DateField(verbose_name="统计日期")
    run_count = models.PositiveIntegerField(default=0, verbose_name="执行次数")
    success_count = models.PositiveIntegerField(default=0, verbose_name="成功次数")
    availability_pct = models.FloatField(default=0, verbose_name="可用率")
    avg_latency_ms = models.FloatField(null=True, blank=True, verbose_name="平均耗时")
    p95_latency_ms = models.FloatField(null=True, blank=True, verbose_name="P95 耗时")
    error_breakdown_text = models.TextField(default="{}", verbose_name="错误分布")

    class Meta:
        db_table = "netprobe_daily_metric"
        verbose_name = "拨测日指标"
        verbose_name_plural = verbose_name
        unique_together = ("task", "region", "metric_date")
        indexes = [
            models.Index(fields=["metric_date", "task"]),
        ]


class NetProbeBatchTask(BaseModel, JsonTextMixin):
    MODE_ONCE = NetProbeTask.MODE_ONCE
    MODE_SCHEDULE = NetProbeTask.MODE_SCHEDULE
    MODE_CHOICES = NetProbeTask.MODE_CHOICES

    INPUT_MODE_TEXT = "text"
    INPUT_MODE_FILE = "file"
    INPUT_MODE_CHOICES = (
        (INPUT_MODE_TEXT, "文本"),
        (INPUT_MODE_FILE, "文件"),
    )

    STATUS_PENDING = NetProbeTask.STATUS_PENDING
    STATUS_RUNNING = NetProbeTask.STATUS_RUNNING
    STATUS_SUCCESS = NetProbeTask.STATUS_SUCCESS
    STATUS_PARTIAL = NetProbeTask.STATUS_PARTIAL
    STATUS_FAILED = NetProbeTask.STATUS_FAILED
    STATUS_CANCELLED = "cancelled"
    STATUS_DISABLED = NetProbeTask.STATUS_DISABLED
    STATUS_CHOICES = (
        (STATUS_PENDING, "待执行"),
        (STATUS_RUNNING, "执行中"),
        (STATUS_SUCCESS, "成功"),
        (STATUS_PARTIAL, "部分成功"),
        (STATUS_FAILED, "失败"),
        (STATUS_CANCELLED, "已停止"),
        (STATUS_DISABLED, "已停用"),
    )

    PROTOCOL_ALL = PROTOCOL_ALL
    PROTOCOL_CHOICES = (
        (NetProbeTask.PROTOCOL_HTTP, "HTTP"),
        (NetProbeTask.PROTOCOL_PING, "PING"),
        (NetProbeTask.PROTOCOL_DNS, "DNS"),
        (NetProbeTask.PROTOCOL_MTR, "MTR"),
        (NetProbeTask.PROTOCOL_TRACEROUTE, "Traceroute"),
        (PROTOCOL_ALL, "全部协议"),
    )

    task_no = models.CharField(max_length=36, unique=True, default="", verbose_name="任务编号")
    mode = models.CharField(max_length=16, choices=MODE_CHOICES, default=MODE_ONCE, verbose_name="任务模式")
    protocol = models.CharField(max_length=16, choices=PROTOCOL_CHOICES, verbose_name="拨测协议")
    input_mode = models.CharField(max_length=16, choices=INPUT_MODE_CHOICES, verbose_name="输入方式")
    source_file_name = models.CharField(max_length=255, blank=True, default="", verbose_name="源文件名")
    region_codes_text = models.TextField(default="[]", verbose_name="地区列表")
    options_text = models.TextField(default="{}", verbose_name="选项")
    schedule_cron = models.CharField(max_length=64, blank=True, default="", verbose_name="Cron")
    is_enabled = models.BooleanField(default=True, verbose_name="启用状态")
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default=STATUS_PENDING, verbose_name="状态")
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="netprobe_batch_tasks",
        verbose_name="创建人",
    )
    client_ip = models.GenericIPAddressField(null=True, blank=True, verbose_name="来源 IP")
    total_input_count = models.PositiveIntegerField(default=0, verbose_name="输入总数")
    valid_target_count = models.PositiveIntegerField(default=0, verbose_name="有效域名数")
    invalid_target_count = models.PositiveIntegerField(default=0, verbose_name="无效域名数")
    duplicate_count = models.PositiveIntegerField(default=0, verbose_name="重复域名数")
    started_at = models.DateTimeField(null=True, blank=True, verbose_name="开始时间")
    finished_at = models.DateTimeField(null=True, blank=True, verbose_name="结束时间")
    last_run_at = models.DateTimeField(null=True, blank=True, verbose_name="最后执行时间")
    next_run_at = models.DateTimeField(null=True, blank=True, verbose_name="下次执行时间")
    scheduler_ref = models.CharField(max_length=128, blank=True, default="", verbose_name="调度引用")

    class Meta:
        db_table = "netprobe_batch_task"
        ordering = ("-id",)
        verbose_name = "批量拨测任务"
        verbose_name_plural = verbose_name
        indexes = [
            models.Index(fields=["task_no", "protocol", "status", "created_by"]),
        ]

    def __str__(self):
        return self.task_no or str(self.id)

    def save(self, *args, **kwargs):
        if not self.task_no:
            self.task_no = "npbatch-" + uuid.uuid4().hex[:23]
        super().save(*args, **kwargs)

    @property
    def options(self):
        return self.loads(self.options_text, {})

    def set_options(self, value):
        self.options_text = self.dumps(value, {})

    @property
    def region_codes(self):
        return self.loads(self.region_codes_text, [])

    def set_region_codes(self, value):
        self.region_codes_text = self.dumps(value, [])


class NetProbeBatchTarget(BaseModel):
    STATUS_VALID = "valid"
    STATUS_INVALID = "invalid"
    STATUS_DUPLICATE = "duplicate"
    STATUS_CHOICES = (
        (STATUS_VALID, "有效"),
        (STATUS_INVALID, "无效"),
        (STATUS_DUPLICATE, "重复"),
    )

    task = models.ForeignKey("NetProbeBatchTask", on_delete=models.CASCADE, related_name="targets", verbose_name="任务")
    line_no = models.PositiveIntegerField(default=0, verbose_name="行号")
    raw_target = models.CharField(max_length=255, verbose_name="原始目标")
    normalized_target = models.CharField(max_length=255, blank=True, default="", verbose_name="规范化目标")
    input_status = models.CharField(max_length=16, choices=STATUS_CHOICES, verbose_name="输入状态")
    skip_reason = models.CharField(max_length=255, blank=True, default="", verbose_name="跳过原因")

    class Meta:
        db_table = "netprobe_batch_target"
        ordering = ("line_no", "id")
        verbose_name = "批量拨测输入目标"
        verbose_name_plural = verbose_name
        indexes = [
            models.Index(fields=["task", "input_status", "normalized_target"]),
        ]

    def __str__(self):
        return self.normalized_target or self.raw_target


class NetProbeBatchExecution(BaseModel):
    TRIGGER_MANUAL = NetProbeExecution.TRIGGER_MANUAL
    TRIGGER_SCHEDULE = NetProbeExecution.TRIGGER_SCHEDULE
    TRIGGER_RETRY = NetProbeExecution.TRIGGER_RETRY
    TRIGGER_CHOICES = NetProbeExecution.TRIGGER_CHOICES

    STATUS_PENDING = NetProbeTask.STATUS_PENDING
    STATUS_RUNNING = NetProbeTask.STATUS_RUNNING
    STATUS_SUCCESS = NetProbeTask.STATUS_SUCCESS
    STATUS_PARTIAL = NetProbeTask.STATUS_PARTIAL
    STATUS_FAILED = NetProbeTask.STATUS_FAILED
    STATUS_CANCELLED = NetProbeBatchTask.STATUS_CANCELLED
    STATUS_CHOICES = (
        (STATUS_PENDING, "待执行"),
        (STATUS_RUNNING, "执行中"),
        (STATUS_SUCCESS, "成功"),
        (STATUS_PARTIAL, "部分成功"),
        (STATUS_FAILED, "失败"),
        (STATUS_CANCELLED, "已停止"),
    )

    task = models.ForeignKey("NetProbeBatchTask", on_delete=models.CASCADE, related_name="executions", verbose_name="任务")
    execution_no = models.CharField(max_length=36, unique=True, default="", verbose_name="执行编号")
    trigger_type = models.CharField(max_length=16, choices=TRIGGER_CHOICES, default=TRIGGER_MANUAL, verbose_name="触发方式")
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default=STATUS_PENDING, verbose_name="状态")
    started_at = models.DateTimeField(null=True, blank=True, verbose_name="开始时间")
    finished_at = models.DateTimeField(null=True, blank=True, verbose_name="结束时间")
    success_count = models.PositiveIntegerField(default=0, verbose_name="成功数")
    failed_count = models.PositiveIntegerField(default=0, verbose_name="失败数")
    availability_ratio = models.FloatField(default=0, verbose_name="可用率")
    avg_latency_ms = models.FloatField(null=True, blank=True, verbose_name="平均耗时")
    summary_message = models.CharField(max_length=255, blank=True, default="", verbose_name="摘要")
    worker_task_id = models.CharField(max_length=64, blank=True, default="", verbose_name="执行任务 ID")
    stop_requested_at = models.DateTimeField(null=True, blank=True, verbose_name="停止请求时间")
    cancelled_at = models.DateTimeField(null=True, blank=True, verbose_name="停止时间")

    class Meta:
        db_table = "netprobe_batch_execution"
        ordering = ("-id",)
        verbose_name = "批量拨测执行"
        verbose_name_plural = verbose_name
        indexes = [
            models.Index(fields=["execution_no", "status", "task"]),
        ]

    def __str__(self):
        return self.execution_no or str(self.id)

    def save(self, *args, **kwargs):
        if not self.execution_no:
            self.execution_no = "npbexec-" + uuid.uuid4().hex[:23]
        super().save(*args, **kwargs)


class NetProbeBatchResult(BaseModel, JsonTextMixin):
    STATUS_SUCCESS = "success"
    STATUS_FAILED = "failed"
    STATUS_CHOICES = (
        (STATUS_SUCCESS, "成功"),
        (STATUS_FAILED, "失败"),
    )

    execution = models.ForeignKey(
        "NetProbeBatchExecution",
        on_delete=models.CASCADE,
        related_name="results",
        verbose_name="执行",
    )
    target = models.CharField(max_length=255, verbose_name="目标")
    protocol = models.CharField(max_length=16, choices=NetProbeBatchTask.PROTOCOL_CHOICES, verbose_name="协议")
    region = models.ForeignKey(
        "NetProbeRegion",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="batch_results",
        verbose_name="地区",
    )
    node = models.ForeignKey(
        "NetProbeNode",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="batch_results",
        verbose_name="节点",
    )
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, verbose_name="状态")
    success = models.BooleanField(default=False, verbose_name="成功")
    resolved_target = models.CharField(max_length=1024, blank=True, default="", verbose_name="解析后的目标")
    latency_ms = models.FloatField(null=True, blank=True, verbose_name="耗时")
    result_code = models.CharField(max_length=64, blank=True, default="", verbose_name="结果码")
    error_code = models.CharField(max_length=64, blank=True, default="", verbose_name="错误码")
    error_message = models.CharField(max_length=255, blank=True, default="", verbose_name="错误信息")
    detail_text = models.TextField(default="{}", verbose_name="明细")
    raw_payload_text = models.TextField(default="{}", verbose_name="原始载荷")

    class Meta:
        db_table = "netprobe_batch_result"
        ordering = ("id",)
        verbose_name = "批量拨测结果"
        verbose_name_plural = verbose_name
        unique_together = (("execution", "target", "protocol", "region", "node"),)
        indexes = [
            models.Index(fields=["execution", "status"]),
            models.Index(fields=["execution", "protocol"]),
            models.Index(fields=["execution", "result_code"]),
            models.Index(fields=["execution", "latency_ms"]),
        ]

    def __str__(self):
        return "%s-%s" % (self.execution_id, self.target)

    @property
    def detail(self):
        return self.loads(self.detail_text, {})

    def set_detail(self, value):
        self.detail_text = self.dumps(value, {})

    @property
    def raw_payload(self):
        return self.loads(self.raw_payload_text, {})

    def set_raw_payload(self, value):
        self.raw_payload_text = self.dumps(value, {})


class ProbeAgent(BaseModel, JsonTextMixin):
    runtime = models.CharField(max_length=64, blank=True, default="", verbose_name="运行时")
    code = models.CharField(max_length=64, unique=True, verbose_name="探针编码")
    node = models.OneToOneField(
        "NetProbeNode",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="agent",
        verbose_name="关联节点",
    )
    version = models.CharField(max_length=64, blank=True, default="", verbose_name="版本")
    broker_client_id = models.CharField(max_length=128, blank=True, default="", verbose_name="Broker 客户端 ID")
    certificate_fingerprint = models.CharField(max_length=255, blank=True, default="", verbose_name="证书指纹")
    certificate_subject = models.CharField(max_length=255, blank=True, default="", verbose_name="证书主题")
    status = models.CharField(max_length=16, choices=AGENT_STATUS_CHOICES, default=AGENT_STATUS_OFFLINE, verbose_name="状态")
    is_enabled = models.BooleanField(default=True, verbose_name="启用状态")
    capabilities_text = models.TextField(default="[]", verbose_name="能力")
    runtime_meta_text = models.TextField(default="{}", verbose_name="运行时信息")
    last_seen_at = models.DateTimeField(null=True, blank=True, verbose_name="最后在线")
    last_event_at = models.DateTimeField(null=True, blank=True, verbose_name="最后事件")
    last_job_at = models.DateTimeField(null=True, blank=True, verbose_name="最后任务时间")
    last_error = models.CharField(max_length=255, blank=True, default="", verbose_name="最近错误")

    class Meta:
        db_table = "probe_agent"
        ordering = ("code",)
        verbose_name = "远程探针"
        verbose_name_plural = verbose_name
        indexes = [
            models.Index(fields=["status", "is_enabled"]),
            models.Index(fields=["last_seen_at"]),
        ]

    def __str__(self):
        return self.code

    @property
    def capabilities(self):
        return self.loads(self.capabilities_text, [])

    def set_capabilities(self, value):
        self.capabilities_text = self.dumps(value, [])

    @property
    def runtime_meta(self):
        return self.loads(self.runtime_meta_text, {})

    def set_runtime_meta(self, value):
        self.runtime_meta_text = self.dumps(value, {})


class ProbeJob(BaseModel, JsonTextMixin):
    KIND_SINGLE = PROBE_JOB_KIND_SINGLE
    KIND_BATCH = "batch"
    KIND_CHOICES = PROBE_JOB_KIND_CHOICES

    STATUS_QUEUED = PROBE_JOB_STATUS_QUEUED
    STATUS_PUBLISHED = "published"
    STATUS_RUNNING = "running"
    STATUS_SUCCESS = "success"
    STATUS_PARTIAL = "partial"
    STATUS_FAILED = "failed"
    STATUS_TIMEOUT = "timeout"
    STATUS_CANCELLED = "cancelled"
    STATUS_CHOICES = PROBE_JOB_STATUS_CHOICES

    job_no = models.CharField(max_length=36, unique=True, default="", verbose_name="任务编号")
    agent = models.ForeignKey("ProbeAgent", on_delete=models.CASCADE, related_name="jobs", verbose_name="探针")
    node = models.ForeignKey("NetProbeNode", null=True, blank=True, on_delete=models.SET_NULL, related_name="probe_jobs", verbose_name="节点")
    kind = models.CharField(max_length=16, choices=KIND_CHOICES, default=KIND_SINGLE, verbose_name="任务类型")
    logical_task_id = models.PositiveIntegerField(default=0, verbose_name="逻辑任务 ID")
    execution_region = models.ForeignKey(
        "NetProbeExecutionRegion",
        null=True,
        blank=True,
        on_delete=models.CASCADE,
        related_name="probe_jobs",
        verbose_name="单任务地区执行",
    )
    batch_execution = models.ForeignKey(
        "NetProbeBatchExecution",
        null=True,
        blank=True,
        on_delete=models.CASCADE,
        related_name="probe_jobs",
        verbose_name="批量执行",
    )
    chunk_index = models.PositiveIntegerField(default=0, verbose_name="分片序号")
    total_steps = models.PositiveIntegerField(default=0, verbose_name="步数")
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default=STATUS_QUEUED, verbose_name="状态")
    publish_topic = models.CharField(max_length=255, blank=True, default="", verbose_name="发布 Topic")
    payload_text = models.TextField(default="{}", verbose_name="发布载荷")
    summary_text = models.TextField(default="{}", verbose_name="执行摘要")
    max_attempts = models.PositiveIntegerField(default=3, verbose_name="最大重试")
    retry_count = models.PositiveIntegerField(default=0, verbose_name="已重试次数")
    leased_until = models.DateTimeField(null=True, blank=True, verbose_name="租约到期")
    published_at = models.DateTimeField(null=True, blank=True, verbose_name="发布时间")
    started_at = models.DateTimeField(null=True, blank=True, verbose_name="开始时间")
    finished_at = models.DateTimeField(null=True, blank=True, verbose_name="结束时间")
    deadline_at = models.DateTimeField(null=True, blank=True, verbose_name="执行截止时间")
    last_error = models.CharField(max_length=255, blank=True, default="", verbose_name="最近错误")

    class Meta:
        db_table = "probe_job"
        ordering = ("id",)
        verbose_name = "探针分发任务"
        verbose_name_plural = verbose_name
        indexes = [
            models.Index(fields=["status", "leased_until"]),
            models.Index(fields=["agent", "status"]),
            models.Index(fields=["kind", "logical_task_id"]),
            models.Index(fields=["execution_region"]),
            models.Index(fields=["batch_execution"]),
        ]

    def __str__(self):
        return self.job_no or str(self.id)

    def save(self, *args, **kwargs):
        if not self.job_no:
            self.job_no = "prjob-" + uuid.uuid4().hex[:25]
        super().save(*args, **kwargs)

    @property
    def payload(self):
        return self.loads(self.payload_text, {})

    def set_payload(self, value):
        self.payload_text = self.dumps(value, {})

    @property
    def summary(self):
        return self.loads(self.summary_text, {})

    def set_summary(self, value):
        self.summary_text = self.dumps(value, {})


class ProbeJobStep(BaseModel, JsonTextMixin):
    STATUS_PENDING = PROBE_STEP_STATUS_PENDING
    STATUS_RUNNING = "running"
    STATUS_SUCCESS = "success"
    STATUS_FAILED = "failed"
    STATUS_CHOICES = PROBE_STEP_STATUS_CHOICES

    job = models.ForeignKey("ProbeJob", on_delete=models.CASCADE, related_name="steps", verbose_name="分发任务")
    sequence = models.PositiveIntegerField(default=1, verbose_name="步骤序号")
    protocol = models.CharField(
        max_length=16,
        choices=tuple((item, item.upper()) for item in PROBE_PROTOCOLS),
        verbose_name="协议",
    )
    target = models.CharField(max_length=255, verbose_name="目标")
    batch_target = models.ForeignKey(
        "NetProbeBatchTarget",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="probe_steps",
        verbose_name="源批量目标",
    )
    options_text = models.TextField(default="{}", verbose_name="选项快照")
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default=STATUS_PENDING, verbose_name="状态")
    resolved_target = models.CharField(max_length=1024, blank=True, default="", verbose_name="解析后的目标")
    latency_ms = models.FloatField(null=True, blank=True, verbose_name="耗时")
    result_code = models.CharField(max_length=64, blank=True, default="", verbose_name="结果码")
    error_code = models.CharField(max_length=64, blank=True, default="", verbose_name="错误码")
    error_message = models.CharField(max_length=255, blank=True, default="", verbose_name="错误信息")
    detail_text = models.TextField(default="{}", verbose_name="明细")
    raw_payload_text = models.TextField(default="{}", verbose_name="原始载荷")
    started_at = models.DateTimeField(null=True, blank=True, verbose_name="开始时间")
    finished_at = models.DateTimeField(null=True, blank=True, verbose_name="结束时间")

    class Meta:
        db_table = "probe_job_step"
        ordering = ("sequence", "id")
        verbose_name = "探针任务步骤"
        verbose_name_plural = verbose_name
        indexes = [
            models.Index(fields=["job", "sequence"]),
            models.Index(fields=["job", "status"]),
        ]

    def __str__(self):
        return "%s-%s" % (self.job_id, self.sequence)

    @property
    def options(self):
        return self.loads(self.options_text, {})

    def set_options(self, value):
        self.options_text = self.dumps(value, {})

    @property
    def detail(self):
        return self.loads(self.detail_text, {})

    def set_detail(self, value):
        self.detail_text = self.dumps(value, {})

    @property
    def raw_payload(self):
        return self.loads(self.raw_payload_text, {})

    def set_raw_payload(self, value):
        self.raw_payload_text = self.dumps(value, {})
