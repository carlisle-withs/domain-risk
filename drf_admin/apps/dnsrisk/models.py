import json

from django.conf import settings
from django.db import models
from django.utils import timezone

from drf_admin.utils.models import BaseModel


class JsonTextMixin(object):
    @staticmethod
    def dumps(value, default):
        return json.dumps(value if value is not None else default, ensure_ascii=False)

    @staticmethod
    def loads(value, default):
        if not value:
            return default
        try:
            return json.loads(value)
        except (TypeError, ValueError):
            return default


class DnsTrustDomain(BaseModel):
    ENV_PROD = "prod"
    ENV_LAB = "lab"
    ENV_CHOICES = (
        (ENV_PROD, "生产"),
        (ENV_LAB, "靶场"),
    )

    IMPORTANCE_CRITICAL = "critical"
    IMPORTANCE_HIGH = "high"
    IMPORTANCE_MEDIUM = "medium"
    IMPORTANCE_CHOICES = (
        (IMPORTANCE_CRITICAL, "关键"),
        (IMPORTANCE_HIGH, "高"),
        (IMPORTANCE_MEDIUM, "中"),
    )

    domain = models.CharField(max_length=255, verbose_name="主域名")
    owner = models.CharField(max_length=128, blank=True, default="", verbose_name="归属人")
    importance = models.CharField(
        max_length=16,
        choices=IMPORTANCE_CHOICES,
        default=IMPORTANCE_HIGH,
        verbose_name="重要级别",
    )
    enabled = models.BooleanField(default=True, verbose_name="启用状态")
    environment = models.CharField(
        max_length=16,
        choices=ENV_CHOICES,
        default=ENV_PROD,
        verbose_name="环境",
    )
    notes = models.TextField(blank=True, default="", verbose_name="备注")

    class Meta:
        db_table = "dnsrisk_trust_domain"
        verbose_name = "DNS 可信域名"
        verbose_name_plural = verbose_name
        ordering = ("environment", "domain")
        unique_together = ("domain", "environment")
        indexes = [
            models.Index(fields=["environment", "enabled"]),
        ]

    def __str__(self):
        return "%s(%s)" % (self.domain, self.environment)


class DnsTrustHost(BaseModel):
    SOURCE_MANUAL = "manual"
    SOURCE_LAB_SEED = "lab_seed"
    SOURCE_CHOICES = (
        (SOURCE_MANUAL, "人工维护"),
        (SOURCE_LAB_SEED, "靶场导入"),
    )

    STATUS_TRUSTED = "trusted"
    STATUS_DRAFT = "draft"
    STATUS_CHOICES = (
        (STATUS_TRUSTED, "可信"),
        (STATUS_DRAFT, "草稿"),
    )

    domain = models.ForeignKey(
        "DnsTrustDomain",
        on_delete=models.CASCADE,
        related_name="hosts",
        verbose_name="主域",
    )
    fqdn = models.CharField(max_length=255, verbose_name="关键主机名")
    baseline_source = models.CharField(
        max_length=16,
        choices=SOURCE_CHOICES,
        default=SOURCE_MANUAL,
        verbose_name="基线来源",
    )
    baseline_status = models.CharField(
        max_length=16,
        choices=STATUS_CHOICES,
        default=STATUS_TRUSTED,
        verbose_name="基线状态",
    )
    baseline_egress_version = models.CharField(
        max_length=64,
        blank=True,
        default="",
        verbose_name="基线采集出口版本",
    )
    baseline_batch = models.ForeignKey(
        "DnsTrustCandidateBatch",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="approved_baseline_hosts",
        verbose_name="基线批准批次",
    )
    baseline_approved_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="dns_trust_baseline_approvals",
        verbose_name="基线审批人",
    )
    baseline_approved_at = models.DateTimeField(null=True, blank=True, verbose_name="基线审批时间")
    baseline_note = models.TextField(blank=True, default="", verbose_name="基线变更说明")
    allow_wildcard = models.BooleanField(default=False, verbose_name="允许泛解析")
    allow_axfr = models.BooleanField(default=False, verbose_name="允许 AXFR")
    allow_rebind = models.BooleanField(default=False, verbose_name="允许 Rebind")
    dnssec_expected = models.BooleanField(default=False, verbose_name="预期启用 DNSSEC")
    enabled = models.BooleanField(default=True, verbose_name="启用状态")
    notes = models.TextField(blank=True, default="", verbose_name="备注")

    class Meta:
        db_table = "dnsrisk_trust_host"
        verbose_name = "DNS 可信主机"
        verbose_name_plural = verbose_name
        ordering = ("domain_id", "fqdn")
        unique_together = ("domain", "fqdn")
        indexes = [
            models.Index(fields=["fqdn", "enabled"]),
        ]

    def __str__(self):
        return self.fqdn


class DnsTrustRecordBaseline(BaseModel):
    SECTION_ANSWER = "answer"
    SECTION_AUTHORITY = "authority"
    SECTION_ADDITIONAL = "additional"
    SECTION_CHOICES = (
        (SECTION_ANSWER, "应答"),
        (SECTION_AUTHORITY, "权威"),
        (SECTION_ADDITIONAL, "附加"),
    )

    host = models.ForeignKey(
        "DnsTrustHost",
        on_delete=models.CASCADE,
        related_name="baseline_records",
        verbose_name="主机",
    )
    section = models.CharField(max_length=16, choices=SECTION_CHOICES, default=SECTION_ANSWER, verbose_name="Section")
    rrname = models.CharField(max_length=255, verbose_name="记录名")
    rrtype = models.CharField(max_length=16, verbose_name="记录类型")
    rrvalue = models.CharField(max_length=255, verbose_name="记录值")
    ttl_min = models.PositiveIntegerField(null=True, blank=True, verbose_name="TTL 下限")
    ttl_max = models.PositiveIntegerField(null=True, blank=True, verbose_name="TTL 上限")
    is_required = models.BooleanField(default=True, verbose_name="是否必须存在")
    egress_version = models.CharField(max_length=64, blank=True, default="", verbose_name="采集出口版本")

    class Meta:
        db_table = "dnsrisk_trust_record_baseline"
        verbose_name = "DNS 基线记录"
        verbose_name_plural = verbose_name
        ordering = ("host_id", "section", "rrname", "rrtype", "rrvalue")
        unique_together = ("host", "section", "rrname", "rrtype", "rrvalue")
        indexes = [
            models.Index(fields=["host", "rrname", "rrtype"]),
        ]

    def __str__(self):
        return "%s %s %s" % (self.rrname, self.rrtype, self.rrvalue)


class DnsTrustDelegationBaseline(BaseModel, JsonTextMixin):
    """上级委派 NS/Glue 基线（与递归解析基线分开保存）。"""

    host = models.OneToOneField(
        "DnsTrustHost",
        on_delete=models.CASCADE,
        related_name="delegation_baseline",
        verbose_name="主机",
    )
    batch = models.ForeignKey(
        "DnsTrustCandidateBatch",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="delegation_baselines",
        verbose_name="候选批次",
    )
    egress_version = models.CharField(max_length=64, blank=True, default="", verbose_name="采集出口版本")
    ns_names_text = models.TextField(default="[]", verbose_name="委派 NS 名称")
    glue_ips_text = models.TextField(default="[]", verbose_name="委派 NS Glue/解析 IP")
    captured_at = models.DateTimeField(null=True, blank=True, verbose_name="采集时间")

    class Meta:
        db_table = "dnsrisk_trust_delegation_baseline"
        verbose_name = "DNS 上级委派基线"
        verbose_name_plural = verbose_name

    @property
    def ns_names(self):
        return self.loads(self.ns_names_text, [])

    @property
    def glue_ips(self):
        return self.loads(self.glue_ips_text, [])


class DnsTrustTldBaseline(BaseModel, JsonTextMixin):
    """根区中 TLD 委派基线（用于顶级域被删除/篡改风险检测）。

    记录某个顶级域（如 com、cn、test）在根区中的正常 NS 委派和 Glue IP，
    判定时与多台根服务器对 <tld> NS 的实际响应比对。
    """

    environment = models.CharField(
        max_length=16,
        choices=DnsTrustDomain.ENV_CHOICES,
        default=DnsTrustDomain.ENV_PROD,
        verbose_name="环境",
    )
    tld = models.CharField(max_length=64, verbose_name="顶级域")
    ns_names_text = models.TextField(default="[]", verbose_name="根区 TLD 委派 NS 名称")
    glue_ips_text = models.TextField(default="[]", verbose_name="根区 TLD Glue IP")
    egress_version = models.CharField(max_length=64, blank=True, default="", verbose_name="采集出口版本")
    captured_at = models.DateTimeField(null=True, blank=True, verbose_name="采集时间")
    enabled = models.BooleanField(default=True, verbose_name="启用状态")
    notes = models.TextField(blank=True, default="", verbose_name="备注")

    class Meta:
        db_table = "dnsrisk_trust_tld_baseline"
        verbose_name = "根区 TLD 委派基线"
        verbose_name_plural = verbose_name
        ordering = ("environment", "tld")
        unique_together = ("environment", "tld")
        indexes = [
            models.Index(fields=["environment", "enabled"]),
        ]

    def __str__(self):
        return "%s.%s" % (self.tld, self.environment)

    @property
    def ns_names(self):
        return self.loads(self.ns_names_text, [])

    @property
    def glue_ips(self):
        return self.loads(self.glue_ips_text, [])




class DnsTrustRegistrationBaseline(BaseModel, JsonTextMixin):
    """域名注册信息基线（用于重要域名注册信息被篡改风险检测）。"""

    environment = models.CharField(
        max_length=16,
        choices=DnsTrustDomain.ENV_CHOICES,
        default=DnsTrustDomain.ENV_PROD,
        verbose_name="环境",
    )
    domain = models.CharField(max_length=255, verbose_name="主域名")
    registrar = models.CharField(max_length=255, blank=True, default="", verbose_name="注册商")
    registry = models.CharField(max_length=255, blank=True, default="", verbose_name="注册局")
    statuses_text = models.TextField(default="[]", verbose_name="域名状态")
    ns_names_text = models.TextField(default="[]", verbose_name="注册 NS 名称")
    expires_at = models.CharField(max_length=64, blank=True, default="", verbose_name="到期时间")
    egress_version = models.CharField(max_length=64, blank=True, default="", verbose_name="采集出口版本")
    captured_at = models.DateTimeField(null=True, blank=True, verbose_name="采集时间")
    enabled = models.BooleanField(default=True, verbose_name="启用状态")
    notes = models.TextField(blank=True, default="", verbose_name="备注")

    class Meta:
        db_table = "dnsrisk_trust_registration_baseline"
        verbose_name = "域名注册信息基线"
        verbose_name_plural = verbose_name
        ordering = ("environment", "domain")
        unique_together = ("environment", "domain")

    def __str__(self):
        return "%s.%s" % (self.domain, self.environment)

    @property
    def statuses(self):
        return self.loads(self.statuses_text, [])

    @property
    def ns_names(self):
        return self.loads(self.ns_names_text, [])


class DnsTrustCandidateBatch(BaseModel, JsonTextMixin):
    SOURCE_MANIFEST = "manifest_import"
    SOURCE_DISCOVERY = "candidate_discovery"
    SOURCE_LAB = "lab_seed"
    SOURCE_CHOICES = (
        (SOURCE_MANIFEST, "主清单导入"),
        (SOURCE_DISCOVERY, "候选发现"),
        (SOURCE_LAB, "靶场导入"),
    )

    STATUS_DRAFT = "draft"
    STATUS_APPROVED = "approved"
    STATUS_REJECTED = "rejected"
    STATUS_CHOICES = (
        (STATUS_DRAFT, "待审核"),
        (STATUS_APPROVED, "已批准"),
        (STATUS_REJECTED, "已拒绝"),
    )

    source_type = models.CharField(max_length=32, choices=SOURCE_CHOICES, default=SOURCE_MANIFEST, verbose_name="来源类型")
    source_label = models.CharField(max_length=128, blank=True, default="", verbose_name="来源说明")
    environment = models.CharField(
        max_length=16,
        choices=DnsTrustDomain.ENV_CHOICES,
        default=DnsTrustDomain.ENV_PROD,
        verbose_name="环境",
    )
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default=STATUS_DRAFT, verbose_name="状态")
    egress_version = models.CharField(max_length=64, blank=True, default="", verbose_name="采集出口版本")
    requested_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="dns_trust_requested_batches",
        verbose_name="发起人",
    )
    approved_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="dns_trust_approved_batches",
        verbose_name="审批人",
    )
    approved_at = models.DateTimeField(null=True, blank=True, verbose_name="审批时间")
    summary_message = models.CharField(max_length=255, blank=True, default="", verbose_name="摘要")
    manifest_text = models.TextField(blank=True, default="", verbose_name="主清单原文")
    meta_text = models.TextField(default="{}", verbose_name="批次元数据")

    class Meta:
        db_table = "dnsrisk_trust_candidate_batch"
        verbose_name = "DNS 候选批次"
        verbose_name_plural = verbose_name
        ordering = ("-id",)
        indexes = [
            models.Index(fields=["environment", "status"]),
            models.Index(fields=["source_type", "create_time"]),
        ]

    @property
    def meta(self):
        return self.loads(self.meta_text, {})


class DnsTrustCandidateRecord(BaseModel):
    STATUS_DRAFT = DnsTrustCandidateBatch.STATUS_DRAFT
    STATUS_APPROVED = DnsTrustCandidateBatch.STATUS_APPROVED
    STATUS_REJECTED = DnsTrustCandidateBatch.STATUS_REJECTED
    STATUS_CHOICES = DnsTrustCandidateBatch.STATUS_CHOICES
    SECTION_CHOICES = DnsTrustRecordBaseline.SECTION_CHOICES

    batch = models.ForeignKey(
        "DnsTrustCandidateBatch",
        on_delete=models.CASCADE,
        related_name="records",
        verbose_name="候选批次",
    )
    host = models.ForeignKey(
        "DnsTrustHost",
        on_delete=models.CASCADE,
        related_name="candidate_records",
        verbose_name="主机",
    )
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default=STATUS_DRAFT, verbose_name="状态")
    section = models.CharField(max_length=16, choices=SECTION_CHOICES, default=DnsTrustRecordBaseline.SECTION_ANSWER, verbose_name="Section")
    rrname = models.CharField(max_length=255, verbose_name="记录名")
    rrtype = models.CharField(max_length=16, verbose_name="记录类型")
    rrvalue = models.CharField(max_length=255, verbose_name="记录值")
    ttl_min = models.PositiveIntegerField(null=True, blank=True, verbose_name="TTL 下限")
    ttl_max = models.PositiveIntegerField(null=True, blank=True, verbose_name="TTL 上限")
    is_required = models.BooleanField(default=True, verbose_name="是否必须存在")
    reviewed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="dns_trust_reviewed_candidates",
        verbose_name="审核人",
    )
    reviewed_at = models.DateTimeField(null=True, blank=True, verbose_name="审核时间")
    review_note = models.TextField(blank=True, default="", verbose_name="审核备注")

    class Meta:
        db_table = "dnsrisk_trust_candidate_record"
        verbose_name = "DNS 候选记录"
        verbose_name_plural = verbose_name
        ordering = ("host_id", "section", "rrname", "rrtype", "rrvalue")
        unique_together = ("batch", "host", "section", "rrname", "rrtype", "rrvalue")
        indexes = [
            models.Index(fields=["host", "status"]),
            models.Index(fields=["batch", "status"]),
        ]


class DnsTrustBuildJob(BaseModel):
    STATUS_PENDING = "pending"
    STATUS_RUNNING = "running"
    STATUS_COMPLETED = "completed"
    STATUS_FAILED = "failed"
    STATUS_CHOICES = (
        (STATUS_PENDING, "待执行"),
        (STATUS_RUNNING, "执行中"),
        (STATUS_COMPLETED, "已完成"),
        (STATUS_FAILED, "失败"),
    )

    environment = models.CharField(
        max_length=16,
        choices=DnsTrustDomain.ENV_CHOICES,
        default=DnsTrustDomain.ENV_PROD,
        verbose_name="环境",
    )
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default=STATUS_PENDING, verbose_name="状态")
    requested_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="dns_trust_build_jobs",
        verbose_name="发起人",
    )
    retry_of = models.ForeignKey(
        "self",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="retry_jobs",
        verbose_name="重试来源任务",
    )
    input_path = models.CharField(max_length=512, verbose_name="输入文件路径")
    source_label = models.CharField(max_length=128, blank=True, default="", verbose_name="来源说明")
    resolver_ip = models.CharField(max_length=64, default="223.5.5.5", verbose_name="解析器")
    timeout_seconds = models.FloatField(default=2, verbose_name="超时秒数")
    chunk_size = models.PositiveIntegerField(default=300, verbose_name="分片大小")
    max_hosts_per_domain = models.PositiveIntegerField(default=3, verbose_name="每域最多主机数")
    limit = models.PositiveIntegerField(null=True, blank=True, verbose_name="最大导入主机数")
    import_only = models.BooleanField(default=False, verbose_name="仅导入主清单")
    auto_approve = models.BooleanField(default=True, verbose_name="自动批准候选")
    total_input_hosts = models.PositiveIntegerField(default=0, verbose_name="输入主机总数")
    total_domains = models.PositiveIntegerField(default=0, verbose_name="域名总数")
    total_chunks = models.PositiveIntegerField(default=0, verbose_name="分片总数")
    processed_chunks = models.PositiveIntegerField(default=0, verbose_name="已完成分片数")
    imported_domains = models.PositiveIntegerField(default=0, verbose_name="已导入域名数")
    imported_hosts = models.PositiveIntegerField(default=0, verbose_name="已导入主机数")
    discovered_hosts = models.PositiveIntegerField(default=0, verbose_name="已发现主机数")
    candidate_records = models.PositiveIntegerField(default=0, verbose_name="候选记录数")
    approved_hosts = models.PositiveIntegerField(default=0, verbose_name="已批准主机数")
    trusted_hosts = models.PositiveIntegerField(default=0, verbose_name="可信主机总数")
    draft_hosts = models.PositiveIntegerField(default=0, verbose_name="草稿主机总数")
    current_chunk = models.PositiveIntegerField(default=0, verbose_name="当前分片序号")
    started_at = models.DateTimeField(null=True, blank=True, verbose_name="开始时间")
    finished_at = models.DateTimeField(null=True, blank=True, verbose_name="结束时间")
    summary_message = models.CharField(max_length=255, blank=True, default="", verbose_name="摘要")
    last_error = models.CharField(max_length=255, blank=True, default="", verbose_name="最近错误")
    celery_task_id = models.CharField(max_length=255, blank=True, default="", verbose_name="Celery 任务 ID")

    class Meta:
        db_table = "dnsrisk_trust_build_job"
        verbose_name = "DNS 可信库构建任务"
        verbose_name_plural = verbose_name
        ordering = ("-id",)
        indexes = [
            models.Index(fields=["environment", "status"]),
            models.Index(fields=["create_time"]),
        ]


class DnsOwnershipMonitorProfile(BaseModel, JsonTextMixin):
    environment = models.CharField(
        max_length=16,
        choices=DnsTrustDomain.ENV_CHOICES,
        default=DnsTrustDomain.ENV_PROD,
        verbose_name="环境",
    )
    name = models.CharField(max_length=128, verbose_name="监测名称")
    enabled = models.BooleanField(default=True, verbose_name="启用状态")
    interval_seconds = models.PositiveIntegerField(default=60, verbose_name="轮询间隔秒数")
    target_detection_seconds = models.PositiveIntegerField(default=120, verbose_name="目标发现时延秒数")
    resolver_ip = models.CharField(max_length=64, default="223.5.5.5", verbose_name="主解析器")
    resolver_pool_text = models.TextField(default="[]", verbose_name="解析器池")
    timeout_seconds = models.FloatField(default=3, verbose_name="超时秒数")
    concurrency = models.PositiveIntegerField(default=10, verbose_name="并发数")
    keyword = models.CharField(max_length=255, blank=True, default="", verbose_name="主机过滤关键字")
    limit = models.PositiveIntegerField(null=True, blank=True, verbose_name="单轮扫描上限")
    domain_ids_text = models.TextField(default="[]", verbose_name="限定主域")
    host_ids_text = models.TextField(default="[]", verbose_name="限定主机")
    last_run_at = models.DateTimeField(null=True, blank=True, verbose_name="最近调度时间")
    last_job = models.ForeignKey(
        "DnsBatchScanJob",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="monitor_profiles",
        verbose_name="最近任务",
    )
    summary_message = models.CharField(max_length=255, blank=True, default="", verbose_name="摘要")

    class Meta:
        db_table = "dnsrisk_monitor_profile"
        verbose_name = "域名所有权风险连续监测"
        verbose_name_plural = verbose_name
        ordering = ("-id",)
        indexes = [
            models.Index(fields=["environment", "enabled"]),
            models.Index(fields=["create_time"]),
        ]

    @property
    def resolver_pool(self):
        return self.loads(self.resolver_pool_text, [])

    @property
    def domain_ids(self):
        return self.loads(self.domain_ids_text, [])

    @property
    def host_ids(self):
        return self.loads(self.host_ids_text, [])


class DnsLabDemoRun(BaseModel, JsonTextMixin):
    STATUS_PENDING = "pending"
    STATUS_RUNNING = "running"
    STATUS_COMPLETED = "completed"
    STATUS_CANCELLED = "cancelled"
    STATUS_FAILED = "failed"
    STATUS_CHOICES = (
        (STATUS_PENDING, "待启动"),
        (STATUS_RUNNING, "执行中"),
        (STATUS_COMPLETED, "已完成"),
        (STATUS_CANCELLED, "已取消"),
        (STATUS_FAILED, "失败"),
    )

    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default=STATUS_PENDING, verbose_name="状态")
    seed = models.CharField(max_length=64, verbose_name="随机种子")
    host_count = models.PositiveIntegerField(default=200, verbose_name="演示主机总数")
    normal_host_count = models.PositiveIntegerField(default=179, verbose_name="正常主机数")
    abnormal_hosts_per_risk = models.PositiveIntegerField(default=3, verbose_name="每类异常主机数")
    window_start_at = models.DateTimeField(null=True, blank=True, verbose_name="风险窗口开始时间")
    window_end_at = models.DateTimeField(null=True, blank=True, verbose_name="风险窗口结束时间")
    started_at = models.DateTimeField(null=True, blank=True, verbose_name="开始时间")
    finished_at = models.DateTimeField(null=True, blank=True, verbose_name="结束时间")
    monitor_profile = models.ForeignKey(
        "DnsOwnershipMonitorProfile",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="demo_runs",
        verbose_name="关联监控任务",
    )
    summary_message = models.CharField(max_length=255, blank=True, default="", verbose_name="摘要")
    last_error = models.CharField(max_length=255, blank=True, default="", verbose_name="最近错误")
    assignment_text = models.TextField(default="[]", verbose_name="主机分配")
    meta_text = models.TextField(default="{}", verbose_name="运行元数据")

    class Meta:
        db_table = "dnsrisk_lab_demo_run"
        verbose_name = "DNS 靶场动态演示运行"
        verbose_name_plural = verbose_name
        ordering = ("-id",)
        indexes = [
            models.Index(fields=["status", "create_time"], name="dnsrisk_lab_status_9968d2_idx"),
        ]

    @property
    def assignments(self):
        return self.loads(self.assignment_text, [])

    @property
    def meta(self):
        return self.loads(self.meta_text, {})


class DnsLabDemoMutationEvent(BaseModel, JsonTextMixin):
    STATUS_PLANNED = "planned"
    STATUS_FIRED = "fired"
    STATUS_CANCELLED = "cancelled"
    STATUS_FAILED = "failed"
    STATUS_CHOICES = (
        (STATUS_PLANNED, "待触发"),
        (STATUS_FIRED, "已触发"),
        (STATUS_CANCELLED, "已取消"),
        (STATUS_FAILED, "失败"),
    )

    demo_run = models.ForeignKey(
        "DnsLabDemoRun",
        on_delete=models.CASCADE,
        related_name="events",
        verbose_name="演示运行",
    )
    risk_type = models.CharField(max_length=32, verbose_name="风险类型")
    sequence_no = models.PositiveIntegerField(default=1, verbose_name="序号")
    planned_at = models.DateTimeField(verbose_name="计划触发时间")
    fired_at = models.DateTimeField(null=True, blank=True, verbose_name="实际触发时间")
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default=STATUS_PLANNED, verbose_name="状态")
    summary_message = models.CharField(max_length=255, blank=True, default="", verbose_name="摘要")
    host_fqdns_text = models.TextField(default="[]", verbose_name="目标主机列表")
    extra_text = models.TextField(default="{}", verbose_name="附加信息")

    class Meta:
        db_table = "dnsrisk_lab_demo_mutation_event"
        verbose_name = "DNS 靶场动态演示事件"
        verbose_name_plural = verbose_name
        ordering = ("demo_run_id", "sequence_no", "id")
        indexes = [
            models.Index(fields=["demo_run", "status"], name="dnsrisk_lab_demo_ru_17f64d_idx"),
            models.Index(fields=["planned_at"], name="dnsrisk_lab_planned_65d936_idx"),
        ]

    @property
    def host_fqdns(self):
        return self.loads(self.host_fqdns_text, [])

    @property
    def extra(self):
        return self.loads(self.extra_text, {})


class DnsBatchScanJob(BaseModel, JsonTextMixin):
    STATUS_PENDING = "pending"
    STATUS_RUNNING = "running"
    STATUS_COMPLETED = "completed"
    STATUS_FAILED = "failed"
    STATUS_CHOICES = (
        (STATUS_PENDING, "待执行"),
        (STATUS_RUNNING, "执行中"),
        (STATUS_COMPLETED, "已完成"),
        (STATUS_FAILED, "失败"),
    )
    ANALYSIS_MODE_DEEP = "deep"
    ANALYSIS_MODE_FAST = "fast"
    ANALYSIS_MODE_CHOICES = (
        (ANALYSIS_MODE_DEEP, "深度分析"),
        (ANALYSIS_MODE_FAST, "快速扫描"),
    )

    environment = models.CharField(
        max_length=16,
        choices=DnsTrustDomain.ENV_CHOICES,
        default=DnsTrustDomain.ENV_PROD,
        verbose_name="环境",
    )
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default=STATUS_PENDING, verbose_name="状态")
    requested_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="dns_batch_scan_jobs",
        verbose_name="发起人",
    )
    resolver_ip = models.CharField(max_length=64, default="8.8.8.8", verbose_name="解析器")
    timeout_seconds = models.FloatField(default=3, verbose_name="超时秒数")
    concurrency = models.PositiveIntegerField(default=10, verbose_name="并发数")
    analysis_mode = models.CharField(
        max_length=16,
        choices=ANALYSIS_MODE_CHOICES,
        default=ANALYSIS_MODE_DEEP,
        verbose_name="分析模式",
    )
    route_sample_percent = models.PositiveSmallIntegerField(default=100, verbose_name="MTR 路由抽样百分比")
    total_domains = models.PositiveIntegerField(default=0, verbose_name="域名总数")
    total_hosts = models.PositiveIntegerField(default=0, verbose_name="主机总数")
    processed_hosts = models.PositiveIntegerField(default=0, verbose_name="已处理主机数")
    success_hosts = models.PositiveIntegerField(default=0, verbose_name="正常主机数")
    suspicious_hosts = models.PositiveIntegerField(default=0, verbose_name="异常主机数")
    error_hosts = models.PositiveIntegerField(default=0, verbose_name="错误主机数")
    started_at = models.DateTimeField(null=True, blank=True, verbose_name="开始时间")
    finished_at = models.DateTimeField(null=True, blank=True, verbose_name="结束时间")
    summary_message = models.CharField(max_length=255, blank=True, default="", verbose_name="摘要")
    last_error = models.CharField(max_length=255, blank=True, default="", verbose_name="最近错误")
    filters_text = models.TextField(default="{}", verbose_name="过滤条件")
    summary_text = models.TextField(default="{}", verbose_name="汇总信息")

    class Meta:
        db_table = "dnsrisk_batch_scan_job"
        verbose_name = "DNS 批量扫描任务"
        verbose_name_plural = verbose_name
        ordering = ("-id",)
        indexes = [
            models.Index(fields=["environment", "status"]),
            models.Index(fields=["create_time"]),
        ]

    @property
    def filters(self):
        return self.loads(self.filters_text, {})

    @property
    def summary(self):
        return self.loads(self.summary_text, {})


class DnsObservationSnapshot(BaseModel, JsonTextMixin):
    STATUS_SUCCESS = "success"
    STATUS_FAILED = "failed"
    STATUS_PARTIAL = "partial"
    STATUS_CHOICES = (
        (STATUS_SUCCESS, "成功"),
        (STATUS_FAILED, "失败"),
        (STATUS_PARTIAL, "部分成功"),
    )

    execution_region = models.OneToOneField(
        "netprobe.NetProbeExecutionRegion",
        null=True,
        blank=True,
        on_delete=models.CASCADE,
        related_name="dns_observation_snapshot",
        verbose_name="地区执行",
    )
    scan_job = models.ForeignKey(
        "DnsBatchScanJob",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="snapshots",
        verbose_name="批量扫描任务",
    )
    host = models.ForeignKey(
        "DnsTrustHost",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="snapshots",
        verbose_name="可信主机",
    )
    fqdn = models.CharField(max_length=255, verbose_name="目标主机名")
    zone_domain = models.CharField(max_length=255, blank=True, default="", verbose_name="主域")
    resolver_ip = models.CharField(max_length=64, blank=True, default="", verbose_name="解析器")
    server_mode = models.CharField(max_length=32, blank=True, default="resolver", verbose_name="服务模式")
    compare_with_trust = models.BooleanField(default=False, verbose_name="是否比对可信库")
    region_code = models.CharField(max_length=32, blank=True, default="", verbose_name="地区编码")
    node_code = models.CharField(max_length=64, blank=True, default="", verbose_name="节点编码")
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default=STATUS_SUCCESS, verbose_name="状态")
    summary_message = models.CharField(max_length=255, blank=True, default="", verbose_name="摘要")
    started_at = models.DateTimeField(null=True, blank=True, verbose_name="开始时间")
    finished_at = models.DateTimeField(null=True, blank=True, verbose_name="结束时间")
    latency_ms = models.FloatField(null=True, blank=True, verbose_name="耗时")
    rcode = models.CharField(max_length=32, blank=True, default="", verbose_name="RCODE")
    error_code = models.CharField(max_length=64, blank=True, default="", verbose_name="错误码")
    error_kind = models.CharField(max_length=64, blank=True, default="", verbose_name="错误类型")
    egress_version = models.CharField(max_length=64, blank=True, default="", verbose_name="采集出口版本")
    query_plan_text = models.TextField(default="[]", verbose_name="查询计划")
    raw_output_text = models.TextField(default="", verbose_name="原始输出")
    flags_text = models.TextField(default="{}", verbose_name="标志位")
    ns_name_list_text = models.TextField(default="[]", verbose_name="NS 名称列表")
    ns_glue_ip_list_text = models.TextField(default="[]", verbose_name="NS Glue IP 列表")
    unique_ip_set_text = models.TextField(default="[]", verbose_name="唯一 IP 集合")
    soa_mname = models.CharField(max_length=255, blank=True, default="", verbose_name="SOA MNAME")
    soa_serial = models.CharField(max_length=64, blank=True, default="", verbose_name="SOA Serial")
    random_label = models.CharField(max_length=255, blank=True, default="", verbose_name="随机子域")
    wildcard_hit = models.BooleanField(default=False, verbose_name="命中泛解析")
    axfr_success = models.BooleanField(default=False, verbose_name="AXFR 成功")
    axfr_record_count = models.PositiveIntegerField(default=0, verbose_name="AXFR 记录数")
    axfr_zone_hash = models.CharField(max_length=64, blank=True, default="", verbose_name="AXFR 区哈希")

    class Meta:
        db_table = "dnsrisk_observation_snapshot"
        verbose_name = "DNS 观测快照"
        verbose_name_plural = verbose_name
        ordering = ("-id",)
        indexes = [
            models.Index(fields=["fqdn", "create_time"]),
            models.Index(fields=["zone_domain", "create_time"]),
        ]

    @property
    def query_plan(self):
        return self.loads(self.query_plan_text, [])

    @property
    def flags(self):
        return self.loads(self.flags_text, {})

    @property
    def ns_name_list(self):
        return self.loads(self.ns_name_list_text, [])

    @property
    def ns_glue_ip_list(self):
        return self.loads(self.ns_glue_ip_list_text, [])

    @property
    def unique_ip_set(self):
        return self.loads(self.unique_ip_set_text, [])


class DnsObservationRecord(BaseModel):
    SECTION_ANSWER = DnsTrustRecordBaseline.SECTION_ANSWER
    SECTION_AUTHORITY = DnsTrustRecordBaseline.SECTION_AUTHORITY
    SECTION_ADDITIONAL = DnsTrustRecordBaseline.SECTION_ADDITIONAL
    SECTION_CHOICES = DnsTrustRecordBaseline.SECTION_CHOICES

    snapshot = models.ForeignKey(
        "DnsObservationSnapshot",
        on_delete=models.CASCADE,
        related_name="records",
        verbose_name="快照",
    )
    step_index = models.PositiveIntegerField(default=1, verbose_name="步骤序号")
    repeat_index = models.PositiveIntegerField(default=1, verbose_name="重复序号")
    query_name = models.CharField(max_length=255, verbose_name="查询名")
    query_type = models.CharField(max_length=16, verbose_name="查询类型")
    transport = models.CharField(max_length=8, default="udp", verbose_name="传输")
    server_mode = models.CharField(max_length=32, default="resolver", verbose_name="服务模式")
    section = models.CharField(max_length=16, choices=SECTION_CHOICES, default=SECTION_ANSWER, verbose_name="Section")
    rrname = models.CharField(max_length=255, verbose_name="记录名")
    rrtype = models.CharField(max_length=16, verbose_name="记录类型")
    rrvalue = models.TextField(verbose_name="记录值")
    ttl = models.PositiveIntegerField(null=True, blank=True, verbose_name="TTL")
    value_kind = models.CharField(max_length=16, blank=True, default="", verbose_name="值类型")
    ip_class = models.CharField(max_length=16, blank=True, default="", verbose_name="IP 分类")
    raw_line = models.TextField(blank=True, default="", verbose_name="原始行")

    class Meta:
        db_table = "dnsrisk_observation_record"
        verbose_name = "DNS 观测记录"
        verbose_name_plural = verbose_name
        ordering = ("snapshot_id", "step_index", "repeat_index", "id")
        indexes = [
            models.Index(fields=["snapshot", "query_name", "rrtype"]),
        ]


class DnsObservationMethodEvidence(BaseModel, JsonTextMixin):
    STATUS_SUCCESS = "success"
    STATUS_FAILED = "failed"
    STATUS_INSUFFICIENT = "insufficient"
    STATUS_CHOICES = (
        (STATUS_SUCCESS, "成功"),
        (STATUS_FAILED, "失败"),
        (STATUS_INSUFFICIENT, "证据不足"),
    )

    snapshot = models.ForeignKey(
        "DnsObservationSnapshot",
        on_delete=models.CASCADE,
        related_name="method_evidence",
        verbose_name="关联快照",
    )
    scan_job = models.ForeignKey(
        "DnsBatchScanJob",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="method_evidence",
        verbose_name="批量扫描任务",
    )
    host = models.ForeignKey(
        "DnsTrustHost",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="method_evidence",
        verbose_name="可信主机",
    )
    method_code = models.CharField(max_length=64, verbose_name="检测方法")
    target_kind = models.CharField(max_length=32, blank=True, default="", verbose_name="目标类型")
    target_name = models.CharField(max_length=255, blank=True, default="", verbose_name="目标名称")
    target_ip = models.CharField(max_length=64, blank=True, default="", verbose_name="目标 IP")
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default=STATUS_SUCCESS, verbose_name="状态")
    egress_version = models.CharField(max_length=64, blank=True, default="", verbose_name="采集出口版本")
    summary_message = models.CharField(max_length=255, blank=True, default="", verbose_name="摘要")
    metrics_text = models.TextField(default="{}", verbose_name="指标")
    evidence_text = models.TextField(default="{}", verbose_name="证据")
    raw_output_text = models.TextField(default="", verbose_name="原始输出")

    class Meta:
        db_table = "dnsrisk_observation_method_evidence"
        verbose_name = "DNS 方法观测证据"
        verbose_name_plural = verbose_name
        ordering = ("-id",)
        indexes = [
            models.Index(fields=["host", "method_code", "target_ip"]),
            models.Index(fields=["snapshot", "method_code"]),
            models.Index(fields=["method_code", "status", "create_time"]),
        ]

    @property
    def metrics(self):
        return self.loads(self.metrics_text, {})

    @property
    def evidence(self):
        return self.loads(self.evidence_text, {})


class DnsRiskVerdictLatest(BaseModel, JsonTextMixin):
    STATUS_NORMAL = "normal"
    STATUS_SUSPICIOUS = "suspicious"
    STATUS_INSUFFICIENT_BASELINE = "insufficient_baseline"
    STATUS_INSUFFICIENT_EVIDENCE = "insufficient_evidence"
    STATUS_ERROR = "error"
    STATUS_CHOICES = (
        (STATUS_NORMAL, "正常"),
        (STATUS_SUSPICIOUS, "异常"),
        (STATUS_INSUFFICIENT_BASELINE, "基线不足"),
        (STATUS_INSUFFICIENT_EVIDENCE, "证据不足"),
        (STATUS_ERROR, "错误"),
    )

    REVIEW_STATUS_UNREVIEWED = "unreviewed"
    REVIEW_STATUS_CONFIRMED = "confirmed"
    REVIEW_STATUS_FALSE_POSITIVE = "false_positive"
    REVIEW_STATUS_CHOICES = (
        (REVIEW_STATUS_UNREVIEWED, "未复核"),
        (REVIEW_STATUS_CONFIRMED, "确认属实"),
        (REVIEW_STATUS_FALSE_POSITIVE, "误报"),
    )

    host = models.ForeignKey(
        "DnsTrustHost",
        on_delete=models.CASCADE,
        related_name="verdicts",
        verbose_name="主机",
    )
    snapshot = models.ForeignKey(
        "DnsObservationSnapshot",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="verdicts",
        verbose_name="关联快照",
    )
    risk_type = models.CharField(max_length=32, verbose_name="风险类型")
    status = models.CharField(max_length=32, choices=STATUS_CHOICES, default=STATUS_NORMAL, verbose_name="状态")
    severity = models.CharField(max_length=16, blank=True, default="", verbose_name="严重级别")
    summary_message = models.CharField(max_length=255, blank=True, default="", verbose_name="摘要")
    detected_at = models.DateTimeField(null=True, blank=True, verbose_name="判定时间")
    evidence_text = models.TextField(default="{}", verbose_name="证据")
    rule_version = models.CharField(max_length=64, blank=True, default="", verbose_name="规则版本")
    confidence_tier = models.CharField(max_length=32, blank=True, default="", verbose_name="置信级别")
    review_status = models.CharField(
        max_length=16,
        choices=REVIEW_STATUS_CHOICES,
        default=REVIEW_STATUS_UNREVIEWED,
        verbose_name="人工复核结论",
    )
    reviewed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="dns_risk_verdict_reviews",
        verbose_name="复核人",
    )
    reviewed_at = models.DateTimeField(null=True, blank=True, verbose_name="复核时间")
    review_note = models.TextField(blank=True, default="", verbose_name="复核说明")

    class Meta:
        db_table = "dnsrisk_verdict_latest"
        verbose_name = "DNS 风险最新结论"
        verbose_name_plural = verbose_name
        ordering = ("host_id", "risk_type")
        unique_together = ("host", "risk_type")
        indexes = [
            models.Index(fields=["risk_type", "status"]),
        ]

    @property
    def evidence(self):
        return self.loads(self.evidence_text, {})


class DnsRiskFeedback(BaseModel, JsonTextMixin):
    LABEL_CONFIRMED = "confirmed"
    LABEL_FALSE_POSITIVE = "false_positive"
    LABEL_FALSE_NEGATIVE = "false_negative"
    LABEL_CHOICES = (
        (LABEL_CONFIRMED, "确认属实"),
        (LABEL_FALSE_POSITIVE, "误报"),
        (LABEL_FALSE_NEGATIVE, "漏报"),
    )

    host = models.ForeignKey(
        DnsTrustHost,
        on_delete=models.CASCADE,
        related_name="risk_feedbacks",
        verbose_name="主机",
    )
    verdict = models.ForeignKey(
        DnsRiskVerdictLatest,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="feedbacks",
        verbose_name="判定结论",
    )
    snapshot = models.ForeignKey(
        DnsObservationSnapshot,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="risk_feedbacks",
        verbose_name="快照",
    )
    environment = models.CharField(max_length=16, blank=True, default="prod", verbose_name="环境")
    risk_type = models.CharField(max_length=32, verbose_name="风险类型")
    label = models.CharField(max_length=32, choices=LABEL_CHOICES, verbose_name="标注结论")
    note = models.TextField(blank=True, default="", verbose_name="标注说明")
    reviewer = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="dns_risk_feedbacks",
        verbose_name="复核人",
    )
    rule_version = models.CharField(max_length=64, blank=True, default="", verbose_name="规则版本")
    reviewed_at = models.DateTimeField(default=timezone.now, verbose_name="复核时间")

    class Meta:
        db_table = "dnsrisk_risk_feedback"
        verbose_name = "DNS 风险人工反馈"
        verbose_name_plural = verbose_name
        ordering = ("-id",)
        indexes = [
            models.Index(fields=["risk_type", "label"]),
            models.Index(fields=["environment", "reviewed_at"]),
        ]


class DnsBatchScanResult(BaseModel, JsonTextMixin):
    STATUS_NORMAL = DnsRiskVerdictLatest.STATUS_NORMAL
    STATUS_SUSPICIOUS = DnsRiskVerdictLatest.STATUS_SUSPICIOUS
    STATUS_INSUFFICIENT_BASELINE = DnsRiskVerdictLatest.STATUS_INSUFFICIENT_BASELINE
    STATUS_INSUFFICIENT_EVIDENCE = DnsRiskVerdictLatest.STATUS_INSUFFICIENT_EVIDENCE
    STATUS_ERROR = DnsRiskVerdictLatest.STATUS_ERROR
    STATUS_CHOICES = DnsRiskVerdictLatest.STATUS_CHOICES

    job = models.ForeignKey(
        "DnsBatchScanJob",
        on_delete=models.CASCADE,
        related_name="results",
        verbose_name="扫描任务",
    )
    domain = models.ForeignKey(
        "DnsTrustDomain",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="scan_results",
        verbose_name="主域",
    )
    host = models.ForeignKey(
        "DnsTrustHost",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="scan_results",
        verbose_name="主机",
    )
    snapshot = models.ForeignKey(
        "DnsObservationSnapshot",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="scan_results",
        verbose_name="快照",
    )
    status = models.CharField(max_length=32, choices=STATUS_CHOICES, default=STATUS_NORMAL, verbose_name="状态")
    severity = models.CharField(max_length=16, blank=True, default="", verbose_name="严重级别")
    suspicious_count = models.PositiveIntegerField(default=0, verbose_name="异常风险数")
    summary_message = models.CharField(max_length=255, blank=True, default="", verbose_name="摘要")
    rcode = models.CharField(max_length=32, blank=True, default="", verbose_name="RCODE")
    error_kind = models.CharField(max_length=64, blank=True, default="", verbose_name="错误类型")
    latency_ms = models.FloatField(null=True, blank=True, verbose_name="耗时")
    risk_types_text = models.TextField(default="[]", verbose_name="风险类型")
    evidence_text = models.TextField(default="{}", verbose_name="证据")

    class Meta:
        db_table = "dnsrisk_batch_scan_result"
        verbose_name = "DNS 批量扫描结果"
        verbose_name_plural = verbose_name
        ordering = ("-id",)
        unique_together = ("job", "host")
        indexes = [
            models.Index(fields=["job", "status"]),
            models.Index(fields=["domain", "status"]),
            models.Index(fields=["host", "status"]),
        ]

    @property
    def risk_types(self):
        return self.loads(self.risk_types_text, [])

    @property
    def evidence(self):
        return self.loads(self.evidence_text, {})


class DnsMidtermReviewRun(BaseModel, JsonTextMixin):
    STATUS_PENDING = "pending"
    STATUS_RUNNING = "running"
    STATUS_COMPLETED = "completed"
    STATUS_CANCELLED = "cancelled"
    STATUS_FAILED = "failed"
    STATUS_CHOICES = (
        (STATUS_PENDING, "待执行"),
        (STATUS_RUNNING, "执行中"),
        (STATUS_COMPLETED, "已完成"),
        (STATUS_CANCELLED, "已取消"),
        (STATUS_FAILED, "失败"),
    )

    requested_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="dns_midterm_review_runs",
        verbose_name="发起人",
    )
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default=STATUS_PENDING, verbose_name="状态")
    seed = models.CharField(max_length=64, blank=True, default="", verbose_name="随机种子")
    current_round = models.PositiveIntegerField(default=0, verbose_name="当前轮次")
    total_rounds = models.PositiveIntegerField(default=10, verbose_name="总轮次")
    total_samples = models.PositiveIntegerField(default=215, verbose_name="总样本数")
    processed_samples = models.PositiveIntegerField(default=0, verbose_name="已处理样本数")
    tp_count = models.PositiveIntegerField(default=0, verbose_name="TP")
    tn_count = models.PositiveIntegerField(default=0, verbose_name="TN")
    fp_count = models.PositiveIntegerField(default=0, verbose_name="FP")
    fn_count = models.PositiveIntegerField(default=0, verbose_name="FN")
    accuracy_percent = models.FloatField(default=0, verbose_name="准确率")
    avg_detection_seconds = models.FloatField(null=True, blank=True, verbose_name="平均发现时间")
    method_count = models.PositiveIntegerField(default=0, verbose_name="有效方法数")
    started_at = models.DateTimeField(null=True, blank=True, verbose_name="开始时间")
    finished_at = models.DateTimeField(null=True, blank=True, verbose_name="结束时间")
    summary_message = models.CharField(max_length=255, blank=True, default="", verbose_name="摘要")
    last_error = models.CharField(max_length=255, blank=True, default="", verbose_name="最近错误")
    conclusion_text = models.TextField(default="{}", verbose_name="结论")
    meta_text = models.TextField(default="{}", verbose_name="元数据")

    class Meta:
        db_table = "dnsrisk_midterm_review_run"
        verbose_name = "中期评审实验批次"
        verbose_name_plural = verbose_name
        ordering = ("-id",)
        indexes = [
            models.Index(fields=["status", "create_time"]),
            models.Index(fields=["requested_by", "create_time"]),
        ]

    @property
    def conclusion(self):
        return self.loads(self.conclusion_text, {})

    @property
    def meta(self):
        return self.loads(self.meta_text, {})


class DnsMidtermReviewRound(BaseModel):
    STATUS_PENDING = DnsMidtermReviewRun.STATUS_PENDING
    STATUS_RUNNING = DnsMidtermReviewRun.STATUS_RUNNING
    STATUS_COMPLETED = DnsMidtermReviewRun.STATUS_COMPLETED
    STATUS_CANCELLED = DnsMidtermReviewRun.STATUS_CANCELLED
    STATUS_FAILED = DnsMidtermReviewRun.STATUS_FAILED
    STATUS_CHOICES = DnsMidtermReviewRun.STATUS_CHOICES

    review_run = models.ForeignKey(
        "DnsMidtermReviewRun",
        on_delete=models.CASCADE,
        related_name="rounds",
        verbose_name="评审批次",
    )
    demo_run = models.ForeignKey(
        "DnsLabDemoRun",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="midterm_review_rounds",
        verbose_name="靶场演示运行",
    )
    round_no = models.PositiveIntegerField(default=1, verbose_name="轮次")
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default=STATUS_PENDING, verbose_name="状态")
    started_at = models.DateTimeField(null=True, blank=True, verbose_name="开始时间")
    finished_at = models.DateTimeField(null=True, blank=True, verbose_name="结束时间")
    summary_message = models.CharField(max_length=255, blank=True, default="", verbose_name="摘要")

    class Meta:
        db_table = "dnsrisk_midterm_review_round"
        verbose_name = "中期评审实验轮次"
        verbose_name_plural = verbose_name
        ordering = ("review_run_id", "round_no")
        unique_together = ("review_run", "round_no")
        indexes = [
            models.Index(fields=["review_run", "status"]),
        ]


class DnsMidtermReviewStepRecord(BaseModel, JsonTextMixin):
    STATUS_PENDING = "pending"
    STATUS_RUNNING = "running"
    STATUS_COMPLETED = "completed"
    STATUS_FAILED = "failed"
    STATUS_CHOICES = (
        (STATUS_PENDING, "待执行"),
        (STATUS_RUNNING, "执行中"),
        (STATUS_COMPLETED, "已完成"),
        (STATUS_FAILED, "失败"),
    )

    review_run = models.ForeignKey(
        "DnsMidtermReviewRun",
        on_delete=models.CASCADE,
        related_name="step_records",
        verbose_name="评审批次",
    )
    executed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="dns_midterm_review_step_records",
        verbose_name="执行人",
    )
    step_no = models.PositiveIntegerField(verbose_name="步骤序号")
    step_code = models.CharField(max_length=32, verbose_name="步骤编码")
    title = models.CharField(max_length=128, verbose_name="步骤标题")
    expected_result = models.CharField(max_length=255, verbose_name="预期结果")
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default=STATUS_PENDING, verbose_name="状态")
    started_at = models.DateTimeField(null=True, blank=True, verbose_name="开始时间")
    finished_at = models.DateTimeField(null=True, blank=True, verbose_name="结束时间")
    summary_message = models.CharField(max_length=255, blank=True, default="", verbose_name="摘要")
    actual_result_text = models.TextField(default="{}", verbose_name="实际结果")
    result_payload_text = models.TextField(default="{}", verbose_name="结果载荷")
    execution_count = models.PositiveIntegerField(default=0, verbose_name="执行次数")

    class Meta:
        db_table = "dnsrisk_midterm_review_step_record"
        verbose_name = "中期评审步骤记录"
        verbose_name_plural = verbose_name
        ordering = ("review_run_id", "step_no", "id")
        unique_together = ("review_run", "step_no")
        indexes = [
            models.Index(fields=["review_run", "step_no"]),
            models.Index(fields=["review_run", "status"]),
        ]

    @property
    def actual_result(self):
        return self.loads(self.actual_result_text, {})

    @property
    def result_payload(self):
        return self.loads(self.result_payload_text, {})


class DnsMidtermReviewSample(BaseModel, JsonTextMixin):
    FILTER_STATUS_NORMAL = "normal"
    FILTER_STATUS_RECOVERED = "recovered"
    FILTER_STATUS_FILTERED = "filtered"
    FILTER_STATUS_FINAL_ALERT = "final_alert"
    FILTER_STATUS_CHOICES = (
        (FILTER_STATUS_NORMAL, "正常"),
        (FILTER_STATUS_RECOVERED, "已恢复"),
        (FILTER_STATUS_FILTERED, "已过滤"),
        (FILTER_STATUS_FINAL_ALERT, "最终告警"),
    )

    KIND_POSITIVE = "positive"
    KIND_NEGATIVE = "negative"
    KIND_CHOICES = (
        (KIND_POSITIVE, "风险正例"),
        (KIND_NEGATIVE, "无风险/可过滤负例"),
    )

    OUTCOME_PENDING = "pending"
    OUTCOME_TP = "TP"
    OUTCOME_TN = "TN"
    OUTCOME_FP = "FP"
    OUTCOME_FN = "FN"
    OUTCOME_CHOICES = (
        (OUTCOME_PENDING, "待判定"),
        (OUTCOME_TP, "TP"),
        (OUTCOME_TN, "TN"),
        (OUTCOME_FP, "FP"),
        (OUTCOME_FN, "FN"),
    )

    review_run = models.ForeignKey(
        "DnsMidtermReviewRun",
        on_delete=models.CASCADE,
        related_name="samples",
        verbose_name="评审批次",
    )
    round = models.ForeignKey(
        "DnsMidtermReviewRound",
        null=True,
        blank=True,
        on_delete=models.CASCADE,
        related_name="samples",
        verbose_name="轮次",
    )
    demo_run = models.ForeignKey(
        "DnsLabDemoRun",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="midterm_review_samples",
        verbose_name="靶场演示运行",
    )
    sample_kind = models.CharField(max_length=16, choices=KIND_CHOICES, default=KIND_POSITIVE, verbose_name="样本类型")
    sample_code = models.CharField(max_length=64, verbose_name="样本编号")
    risk_type = models.CharField(max_length=32, blank=True, default="", verbose_name="风险类型")
    risk_label = models.CharField(max_length=128, blank=True, default="", verbose_name="风险名称")
    target_object = models.CharField(max_length=255, blank=True, default="", verbose_name="目标对象")
    expected_result = models.CharField(max_length=255, blank=True, default="", verbose_name="预期结果")
    actual_risk_types_text = models.TextField(default="[]", verbose_name="实际风险类型")
    outcome = models.CharField(max_length=16, choices=OUTCOME_CHOICES, default=OUTCOME_PENDING, verbose_name="判定")
    injection_at = models.DateTimeField(null=True, blank=True, verbose_name="注入时间")
    detected_at = models.DateTimeField(null=True, blank=True, verbose_name="发现时间")
    first_retest_at = models.DateTimeField(null=True, blank=True, verbose_name="首次复测时间")
    confirmed_at = models.DateTimeField(null=True, blank=True, verbose_name="风险确认时间")
    detection_lag_seconds = models.FloatField(null=True, blank=True, verbose_name="发现耗时")
    filter_status = models.CharField(
        max_length=16,
        choices=FILTER_STATUS_CHOICES,
        blank=True,
        default="",
        verbose_name="过滤状态",
    )
    attribution_conclusion = models.CharField(max_length=255, blank=True, default="", verbose_name="归因结论")
    evidence_text = models.TextField(default="{}", verbose_name="证据")
    evidence_ids_text = models.TextField(default="[]", verbose_name="证据编号")
    method_codes_text = models.TextField(default="[]", verbose_name="方法编码")
    method_results_text = models.TextField(default="[]", verbose_name="方法结果")
    timeliness_record_text = models.TextField(default="{}", verbose_name="时效记录")
    review_artifacts_text = models.TextField(default="{}", verbose_name="评审产物")
    summary_message = models.CharField(max_length=255, blank=True, default="", verbose_name="摘要")

    class Meta:
        db_table = "dnsrisk_midterm_review_sample"
        verbose_name = "中期评审实验样本"
        verbose_name_plural = verbose_name
        ordering = ("review_run_id", "round_id", "id")
        unique_together = ("review_run", "sample_code")
        indexes = [
            models.Index(fields=["review_run", "sample_kind", "outcome"]),
            models.Index(fields=["round", "risk_type"]),
        ]

    @property
    def actual_risk_types(self):
        return self.loads(self.actual_risk_types_text, [])

    @property
    def evidence(self):
        return self.loads(self.evidence_text, {})

    @property
    def evidence_ids(self):
        return self.loads(self.evidence_ids_text, [])

    @property
    def method_codes(self):
        return self.loads(self.method_codes_text, [])

    @property
    def method_results(self):
        return self.loads(self.method_results_text, [])

    @property
    def timeliness_record(self):
        return self.loads(self.timeliness_record_text, {})

    @property
    def review_artifacts(self):
        return self.loads(self.review_artifacts_text, {})


class IntelExportJob(BaseModel, JsonTextMixin):
    """面向第三方情报平台(开源平台)的异步导出任务."""

    STATUS_PENDING = "pending"
    STATUS_RUNNING = "running"
    STATUS_COMPLETED = "completed"
    STATUS_FAILED = "failed"
    STATUS_CHOICES = (
        (STATUS_PENDING, "待执行"),
        (STATUS_RUNNING, "执行中"),
        (STATUS_COMPLETED, "已完成"),
        (STATUS_FAILED, "失败"),
    )

    FORMAT_JSON = "json"
    FORMAT_NDJSON = "ndjson"
    FORMAT_CSV = "csv"
    FORMAT_CHOICES = (
        (FORMAT_JSON, "JSON"),
        (FORMAT_NDJSON, "NDJSON"),
        (FORMAT_CSV, "CSV"),
    )

    format_code = models.CharField(max_length=16, choices=FORMAT_CHOICES, default=FORMAT_JSON, verbose_name="导出格式")
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default=STATUS_PENDING, verbose_name="状态")
    filters = models.TextField(default="{}", verbose_name="过滤条件")
    callback_url = models.CharField(max_length=500, blank=True, default="", verbose_name="完成回调地址")
    callback_status = models.CharField(max_length=255, blank=True, default="", verbose_name="回调结果")
    result_file = models.CharField(max_length=500, blank=True, default="", verbose_name="结果文件名")
    result_sha256 = models.CharField(max_length=64, blank=True, default="", verbose_name="结果文件SHA256")
    total_records = models.PositiveIntegerField(default=0, verbose_name="记录数")
    error_message = models.TextField(blank=True, default="", verbose_name="错误信息")
    started_at = models.DateTimeField(null=True, blank=True, verbose_name="开始时间")
    finished_at = models.DateTimeField(null=True, blank=True, verbose_name="完成时间")

    class Meta:
        db_table = "dnsrisk_intel_export_job"
        verbose_name = "情报导出任务"
        verbose_name_plural = verbose_name
        ordering = ("-id",)

    @property
    def filters_data(self):
        return self.loads(self.filters, {})


class IntelScanTask(BaseModel):
    """开放平台(情报平台)提交的一次性域名检测任务, 域名不进入可信资产库."""

    STATUS_PENDING = "pending"
    STATUS_RUNNING = "running"
    STATUS_COMPLETED = "completed"
    STATUS_FAILED = "failed"
    STATUS_CHOICES = (
        (STATUS_PENDING, "待执行"),
        (STATUS_RUNNING, "执行中"),
        (STATUS_COMPLETED, "已完成"),
        (STATUS_FAILED, "失败"),
    )

    submitter = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="intel_scan_tasks",
        verbose_name="提交人",
    )
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default=STATUS_PENDING, verbose_name="状态")
    resolver = models.CharField(max_length=64, default="8.8.8.8", verbose_name="解析器")
    timeout_seconds = models.FloatField(default=3, verbose_name="超时秒数")
    concurrency = models.PositiveIntegerField(default=10, verbose_name="并发数")
    total_domains = models.PositiveIntegerField(default=0, verbose_name="域名总数")
    processed_domains = models.PositiveIntegerField(default=0, verbose_name="已处理域名数")
    success_domains = models.PositiveIntegerField(default=0, verbose_name="正常域名数")
    suspicious_domains = models.PositiveIntegerField(default=0, verbose_name="异常域名数")
    error_domains = models.PositiveIntegerField(default=0, verbose_name="错误域名数")
    summary_message = models.CharField(max_length=255, blank=True, default="", verbose_name="摘要")
    last_error = models.TextField(blank=True, default="", verbose_name="错误信息")
    started_at = models.DateTimeField(null=True, blank=True, verbose_name="开始时间")
    finished_at = models.DateTimeField(null=True, blank=True, verbose_name="完成时间")

    class Meta:
        db_table = "dnsrisk_intel_scan_task"
        verbose_name = "开放平台检测任务"
        verbose_name_plural = verbose_name
        ordering = ("-id",)


class IntelScanTaskDomain(BaseModel, JsonTextMixin):
    """开放平台检测任务的单个检测对象(域名/FQDN)及其结果."""

    STATUS_PENDING = "pending"
    STATUS_NORMAL = "normal"
    STATUS_SUSPICIOUS = "suspicious"
    STATUS_INSUFFICIENT_BASELINE = "insufficient_baseline"
    STATUS_INSUFFICIENT_EVIDENCE = "insufficient_evidence"
    STATUS_ERROR = "error"
    STATUS_CHOICES = (
        (STATUS_PENDING, "待检测"),
        (STATUS_NORMAL, "正常"),
        (STATUS_SUSPICIOUS, "异常"),
        (STATUS_INSUFFICIENT_BASELINE, "基线不足"),
        (STATUS_INSUFFICIENT_EVIDENCE, "证据不足"),
        (STATUS_ERROR, "错误"),
    )

    task = models.ForeignKey(
        "IntelScanTask",
        on_delete=models.CASCADE,
        related_name="domains",
        verbose_name="检测任务",
    )
    domain = models.CharField(max_length=255, verbose_name="提交主域")
    fqdn = models.CharField(max_length=255, verbose_name="检测对象")
    status = models.CharField(max_length=32, choices=STATUS_CHOICES, default=STATUS_PENDING, verbose_name="状态")
    severity = models.CharField(max_length=16, blank=True, default="", verbose_name="严重级别")
    suspicious_count = models.PositiveIntegerField(default=0, verbose_name="异常风险数")
    summary_message = models.CharField(max_length=255, blank=True, default="", verbose_name="摘要")
    rcode = models.CharField(max_length=32, blank=True, default="", verbose_name="RCODE")
    error_kind = models.CharField(max_length=64, blank=True, default="", verbose_name="错误类型")
    latency_ms = models.FloatField(null=True, blank=True, verbose_name="耗时")
    risk_types_text = models.TextField(default="[]", verbose_name="风险类型")
    evidence_text = models.TextField(default="{}", verbose_name="证据")

    class Meta:
        db_table = "dnsrisk_intel_scan_task_domain"
        verbose_name = "开放平台检测对象"
        verbose_name_plural = verbose_name
        ordering = ("-id",)
        unique_together = ("task", "fqdn")
