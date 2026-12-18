from rest_framework import serializers

from dnsrisk.models import (
    DnsBatchScanJob,
    DnsBatchScanResult,
    DnsObservationSnapshot,
    DnsOwnershipMonitorProfile,
    DnsRiskVerdictLatest,
    DnsTrustBuildJob,
    DnsTrustCandidateBatch,
    DnsTrustCandidateRecord,
    DnsTrustDomain,
    DnsTrustHost,
    DnsTrustRecordBaseline,
)
from dnsrisk.services import STABLE_BATCH_RISKS, get_method_code_by_risk, get_method_label_by_code, get_risk_confidence_label, get_risk_confidence_tier


class DnsTrustDomainSerializer(serializers.ModelSerializer):
    hostCount = serializers.SerializerMethodField()

    class Meta:
        model = DnsTrustDomain
        fields = (
            "id",
            "domain",
            "owner",
            "importance",
            "enabled",
            "environment",
            "notes",
            "create_time",
            "update_time",
            "hostCount",
        )

    def get_hostCount(self, obj):
        host_count = getattr(obj, "host_count", None)
        if host_count is not None:
            return host_count
        return obj.hosts.count()


class DnsTrustHostSerializer(serializers.ModelSerializer):
    domainId = serializers.IntegerField(source="domain_id", required=False)
    domainName = serializers.CharField(source="domain.domain", read_only=True)
    environment = serializers.CharField(source="domain.environment", read_only=True)
    baselineCount = serializers.SerializerMethodField()
    pendingCandidateCount = serializers.SerializerMethodField()

    class Meta:
        model = DnsTrustHost
        fields = (
            "id",
            "domainId",
            "domainName",
            "environment",
            "fqdn",
            "baseline_source",
            "baseline_status",
            "baseline_egress_version",
            "baseline_batch_id",
            "baseline_approved_at",
            "baseline_note",
            "allow_wildcard",
            "allow_axfr",
            "allow_rebind",
            "dnssec_expected",
            "enabled",
            "notes",
            "create_time",
            "update_time",
            "baselineCount",
            "pendingCandidateCount",
        )

    def get_baselineCount(self, obj):
        baseline_count = getattr(obj, "baseline_count", None)
        if baseline_count is not None:
            return baseline_count
        return obj.baseline_records.count()

    def get_pendingCandidateCount(self, obj):
        pending_candidate_count = getattr(obj, "pending_candidate_count", None)
        if pending_candidate_count is not None:
            return pending_candidate_count
        return obj.candidate_records.filter(status=DnsTrustCandidateRecord.STATUS_DRAFT).count()


class DnsTrustHostCreateSerializer(serializers.Serializer):
    domain_id = serializers.IntegerField()
    fqdn = serializers.CharField(max_length=255)
    baseline_source = serializers.ChoiceField(choices=DnsTrustHost.SOURCE_CHOICES, required=False, default=DnsTrustHost.SOURCE_MANUAL)
    baseline_status = serializers.ChoiceField(choices=DnsTrustHost.STATUS_CHOICES, required=False, default=DnsTrustHost.STATUS_TRUSTED)
    allow_wildcard = serializers.BooleanField(required=False, default=False)
    allow_axfr = serializers.BooleanField(required=False, default=False)
    allow_rebind = serializers.BooleanField(required=False, default=False)
    dnssec_expected = serializers.BooleanField(required=False, default=False)
    enabled = serializers.BooleanField(required=False, default=True)
    notes = serializers.CharField(required=False, allow_blank=True, default="")

    def validate_domain_id(self, value):
        if not DnsTrustDomain.objects.filter(id=value).exists():
            raise serializers.ValidationError("主域不存在")
        return value

    def validate_fqdn(self, value):
        value = value.strip().rstrip(".").lower()
        if not value:
            raise serializers.ValidationError("主机名不能为空")
        return value


class DnsTrustRecordBaselineSerializer(serializers.ModelSerializer):
    class Meta:
        model = DnsTrustRecordBaseline
        fields = (
            "id",
            "section",
            "rrname",
            "rrtype",
            "rrvalue",
            "ttl_min",
            "ttl_max",
            "is_required",
        )


class DnsTrustCandidateRecordSerializer(serializers.ModelSerializer):
    reviewedBy = serializers.CharField(source="reviewed_by.username", read_only=True)

    class Meta:
        model = DnsTrustCandidateRecord
        fields = (
            "id",
            "status",
            "section",
            "rrname",
            "rrtype",
            "rrvalue",
            "ttl_min",
            "ttl_max",
            "is_required",
            "reviewedBy",
            "reviewed_at",
            "review_note",
        )


class DnsTrustCandidateBatchSerializer(serializers.ModelSerializer):
    requestedBy = serializers.CharField(source="requested_by.username", read_only=True)
    approvedBy = serializers.CharField(source="approved_by.username", read_only=True)
    candidateCount = serializers.SerializerMethodField()

    class Meta:
        model = DnsTrustCandidateBatch
        fields = (
            "id",
            "source_type",
            "source_label",
            "environment",
            "status",
            "requestedBy",
            "approvedBy",
            "approved_at",
            "summary_message",
            "create_time",
            "candidateCount",
        )

    def get_candidateCount(self, obj):
        candidate_count = getattr(obj, "candidate_count", None)
        if candidate_count is not None:
            return candidate_count
        return obj.records.count()


class DnsTrustManifestImportSerializer(serializers.Serializer):
    FORMAT_AUTO = "auto"
    FORMAT_JSON = "json"
    FORMAT_YAML = "yaml"
    FORMAT_CHOICES = (
        (FORMAT_AUTO, "自动识别"),
        (FORMAT_JSON, "JSON"),
        (FORMAT_YAML, "YAML"),
    )

    manifest_text = serializers.CharField()
    format = serializers.ChoiceField(choices=FORMAT_CHOICES, required=False, default=FORMAT_AUTO)
    source_label = serializers.CharField(max_length=128, required=False, allow_blank=True, default="")


class DnsTrustCandidateDiscoverySerializer(serializers.Serializer):
    environment = serializers.ChoiceField(choices=DnsTrustDomain.ENV_CHOICES, required=False, default=DnsTrustDomain.ENV_PROD)
    domain_ids = serializers.ListField(child=serializers.IntegerField(), required=False, default=list)
    host_ids = serializers.ListField(child=serializers.IntegerField(), required=False, default=list)
    resolver = serializers.CharField(required=False, default="8.8.8.8")
    timeout = serializers.FloatField(required=False, default=3)
    source_label = serializers.CharField(max_length=128, required=False, allow_blank=True, default="")


class DnsTrustCandidateReviewSerializer(serializers.Serializer):
    batch_id = serializers.IntegerField()
    review_note = serializers.CharField(required=False, allow_blank=True, default="")


class DnsTrustBulkReviewSerializer(serializers.Serializer):
    batch_id = serializers.IntegerField()
    host_ids = serializers.ListField(child=serializers.IntegerField(), required=False, default=list)
    domain_ids = serializers.ListField(child=serializers.IntegerField(), required=False, default=list)
    review_note = serializers.CharField(required=False, allow_blank=True, default="")


class DnsTrustBuildJobCreateSerializer(serializers.Serializer):
    input_path = serializers.CharField(max_length=512)
    environment = serializers.ChoiceField(choices=DnsTrustDomain.ENV_CHOICES, required=False, default=DnsTrustDomain.ENV_PROD)
    limit = serializers.IntegerField(required=False, allow_null=True, min_value=1, max_value=30000)
    chunk_size = serializers.IntegerField(required=False, default=300, min_value=1, max_value=2000)
    max_hosts_per_domain = serializers.IntegerField(required=False, default=3, min_value=1, max_value=10)
    resolver = serializers.CharField(required=False, default="223.5.5.5")
    timeout = serializers.FloatField(required=False, default=2, min_value=0.5, max_value=20)
    source_label = serializers.CharField(max_length=128, required=False, allow_blank=True, default="")
    import_only = serializers.BooleanField(required=False, default=False)
    auto_approve = serializers.BooleanField(required=False, default=True)

    def validate_input_path(self, value):
        value = str(value or "").strip()
        if not value:
            raise serializers.ValidationError("请输入域名文件路径")
        return value


class DnsTrustBuildJobSerializer(serializers.ModelSerializer):
    requestedBy = serializers.CharField(source="requested_by.username", read_only=True)
    retryOfId = serializers.IntegerField(source="retry_of_id", read_only=True)
    progressPercent = serializers.SerializerMethodField()

    class Meta:
        model = DnsTrustBuildJob
        fields = (
            "id",
            "environment",
            "status",
            "requestedBy",
            "retryOfId",
            "input_path",
            "source_label",
            "resolver_ip",
            "timeout_seconds",
            "chunk_size",
            "max_hosts_per_domain",
            "limit",
            "import_only",
            "auto_approve",
            "total_input_hosts",
            "total_domains",
            "total_chunks",
            "processed_chunks",
            "imported_domains",
            "imported_hosts",
            "discovered_hosts",
            "candidate_records",
            "approved_hosts",
            "trusted_hosts",
            "draft_hosts",
            "current_chunk",
            "started_at",
            "finished_at",
            "summary_message",
            "last_error",
            "celery_task_id",
            "progressPercent",
            "create_time",
            "update_time",
        )

    def get_progressPercent(self, obj):
        if not obj.total_chunks:
            return 0
        return round((obj.processed_chunks / obj.total_chunks) * 100, 2)


class DnsBatchScanJobCreateSerializer(serializers.Serializer):
    environment = serializers.ChoiceField(choices=DnsTrustDomain.ENV_CHOICES, required=False, default=DnsTrustDomain.ENV_PROD)
    domain_ids = serializers.ListField(child=serializers.IntegerField(), required=False, default=list)
    host_ids = serializers.ListField(child=serializers.IntegerField(), required=False, default=list)
    resolver = serializers.CharField(required=False, default="8.8.8.8")
    resolver_pool = serializers.ListField(child=serializers.CharField(), required=False, default=list)
    timeout = serializers.FloatField(required=False, default=3)
    concurrency = serializers.IntegerField(required=False, allow_null=True, default=None, min_value=0, max_value=128)
    analysis_mode = serializers.ChoiceField(
        choices=DnsBatchScanJob.ANALYSIS_MODE_CHOICES,
        required=False,
        default=DnsBatchScanJob.ANALYSIS_MODE_DEEP,
    )
    route_sample_percent = serializers.IntegerField(required=False, min_value=0, max_value=100, default=100)
    keyword = serializers.CharField(required=False, allow_blank=True, default="")
    limit = serializers.IntegerField(required=False, min_value=1, max_value=5000)


class DnsBatchScanJobSerializer(serializers.ModelSerializer):
    requestedBy = serializers.CharField(source="requested_by.username", read_only=True)
    filters = serializers.SerializerMethodField()
    summary = serializers.SerializerMethodField()
    progressPercent = serializers.SerializerMethodField()

    class Meta:
        model = DnsBatchScanJob
        fields = (
            "id",
            "environment",
            "status",
            "requestedBy",
            "resolver_ip",
            "timeout_seconds",
            "concurrency",
            "analysis_mode",
            "route_sample_percent",
            "total_domains",
            "total_hosts",
            "processed_hosts",
            "success_hosts",
            "suspicious_hosts",
            "error_hosts",
            "started_at",
            "finished_at",
            "summary_message",
            "last_error",
            "filters",
            "summary",
            "progressPercent",
            "create_time",
            "update_time",
        )

    def get_filters(self, obj):
        if self.context.get("omit_filters"):
            return {}
        filters = obj.filters
        if not self.context.get("compact_filters"):
            return filters
        return self._compact_mapping(filters)

    def get_summary(self, obj):
        if self.context.get("omit_summary"):
            return {
                "processedHosts": obj.processed_hosts,
                "totalHosts": obj.total_hosts,
                "successHosts": obj.success_hosts,
                "suspiciousHosts": obj.suspicious_hosts,
                "errorHosts": obj.error_hosts,
                "progressPercent": self.get_progressPercent(obj),
            }
        summary = dict(obj.summary)
        risk_counts = summary.get("riskTypeCounts")
        if isinstance(risk_counts, dict):
            summary["riskTypeCounts"] = {
                key: value for key, value in risk_counts.items() if key in STABLE_BATCH_RISKS
            }
        if not self.context.get("compact_filters"):
            return summary
        return {key: value for key, value in summary.items() if not str(key).startswith("_")}

    def get_progressPercent(self, obj):
        if not obj.total_hosts:
            return 0
        return round((obj.processed_hosts / obj.total_hosts) * 100, 2)

    def _compact_mapping(self, payload):
        compacted = {}
        for key, value in (payload or {}).items():
            if isinstance(value, list) and len(value) > 50:
                compacted[key] = {
                    "count": len(value),
                    "preview": value[:10],
                    "truncated": True,
                }
            else:
                compacted[key] = value
        return compacted


class DnsOwnershipMonitorProfileCreateSerializer(serializers.Serializer):
    name = serializers.CharField(max_length=128)
    environment = serializers.ChoiceField(choices=DnsTrustDomain.ENV_CHOICES, required=False, default=DnsTrustDomain.ENV_PROD)
    enabled = serializers.BooleanField(required=False, default=True)
    interval_seconds = serializers.IntegerField(required=False, default=60, min_value=30, max_value=3600)
    target_detection_seconds = serializers.IntegerField(required=False, default=120, min_value=60, max_value=3600)
    resolver = serializers.CharField(required=False, default="223.5.5.5")
    resolver_pool = serializers.ListField(child=serializers.CharField(), required=False, default=list)
    timeout = serializers.FloatField(required=False, default=3, min_value=0.5, max_value=20)
    concurrency = serializers.IntegerField(required=False, allow_null=True, default=None, min_value=0, max_value=128)
    keyword = serializers.CharField(required=False, allow_blank=True, default="")
    limit = serializers.IntegerField(required=False, allow_null=True, min_value=1, max_value=5000)
    domain_ids = serializers.ListField(child=serializers.IntegerField(), required=False, default=list)
    host_ids = serializers.ListField(child=serializers.IntegerField(), required=False, default=list)


class DnsOwnershipMonitorProfileSerializer(serializers.ModelSerializer):
    lastJobId = serializers.IntegerField(source="last_job_id", read_only=True)
    resolverPool = serializers.SerializerMethodField()
    domainIds = serializers.SerializerMethodField()
    hostIds = serializers.SerializerMethodField()

    class Meta:
        model = DnsOwnershipMonitorProfile
        fields = (
            "id",
            "environment",
            "name",
            "enabled",
            "interval_seconds",
            "target_detection_seconds",
            "resolver_ip",
            "resolverPool",
            "timeout_seconds",
            "concurrency",
            "keyword",
            "limit",
            "domainIds",
            "hostIds",
            "last_run_at",
            "lastJobId",
            "summary_message",
            "create_time",
            "update_time",
        )

    def get_resolverPool(self, obj):
        return obj.resolver_pool

    def get_domainIds(self, obj):
        return obj.domain_ids

    def get_hostIds(self, obj):
        return obj.host_ids


class DnsBatchScanResultSerializer(serializers.ModelSerializer):
    domainName = serializers.CharField(source="domain.domain", read_only=True)
    hostFqdn = serializers.CharField(source="host.fqdn", read_only=True)
    snapshotId = serializers.IntegerField(source="snapshot_id", read_only=True)
    riskTypes = serializers.SerializerMethodField()
    evidence = serializers.SerializerMethodField()
    confidenceTier = serializers.SerializerMethodField()
    confidenceLabel = serializers.SerializerMethodField()
    confidenceLabels = serializers.SerializerMethodField()

    class Meta:
        model = DnsBatchScanResult
        fields = (
            "id",
            "domain_id",
            "domainName",
            "host_id",
            "hostFqdn",
            "snapshotId",
            "status",
            "severity",
            "confidenceTier",
            "confidenceLabel",
            "confidenceLabels",
            "suspicious_count",
            "summary_message",
            "rcode",
            "error_kind",
            "latency_ms",
            "riskTypes",
            "evidence",
            "create_time",
        )

    def get_riskTypes(self, obj):
        return [item for item in (obj.risk_types or []) if item in STABLE_BATCH_RISKS]

    def get_evidence(self, obj):
        return obj.evidence

    def get_confidenceTier(self, obj):
        risk_types = self.get_riskTypes(obj)
        tiers = [get_risk_confidence_tier(item) for item in risk_types if get_risk_confidence_tier(item)]
        if "high_confidence" in tiers:
            return "high_confidence"
        if "review_required" in tiers:
            return "review_required"
        return ""

    def get_confidenceLabel(self, obj):
        tier = self.get_confidenceTier(obj)
        if tier == "high_confidence":
            return "高置信异常"
        if tier == "review_required":
            return "需复核异常"
        return ""

    def get_confidenceLabels(self, obj):
        labels = []
        for risk_type in self.get_riskTypes(obj):
            label = get_risk_confidence_label(risk_type)
            if label and label not in labels:
                labels.append(label)
        return labels


class DnsObservationSnapshotSerializer(serializers.ModelSerializer):
    queryPlan = serializers.SerializerMethodField()
    flags = serializers.SerializerMethodField()
    nsNameList = serializers.SerializerMethodField()
    nsGlueIpList = serializers.SerializerMethodField()
    uniqueIpSet = serializers.SerializerMethodField()
    records = serializers.SerializerMethodField()

    class Meta:
        model = DnsObservationSnapshot
        fields = (
            "id",
            "fqdn",
            "zone_domain",
            "resolver_ip",
            "server_mode",
            "compare_with_trust",
            "region_code",
            "node_code",
            "status",
            "summary_message",
            "started_at",
            "finished_at",
            "latency_ms",
            "rcode",
            "error_code",
            "error_kind",
            "soa_mname",
            "soa_serial",
            "random_label",
            "wildcard_hit",
            "axfr_success",
            "axfr_record_count",
            "axfr_zone_hash",
            "queryPlan",
            "flags",
            "nsNameList",
            "nsGlueIpList",
            "uniqueIpSet",
            "records",
            "create_time",
        )

    def get_queryPlan(self, obj):
        return obj.query_plan

    def get_flags(self, obj):
        return obj.flags

    def get_nsNameList(self, obj):
        return obj.ns_name_list

    def get_nsGlueIpList(self, obj):
        return obj.ns_glue_ip_list

    def get_uniqueIpSet(self, obj):
        return obj.unique_ip_set

    def get_records(self, obj):
        return [
            {
                "step_index": item.step_index,
                "repeat_index": item.repeat_index,
                "query_name": item.query_name,
                "query_type": item.query_type,
                "transport": item.transport,
                "server_mode": item.server_mode,
                "section": item.section,
                "rrname": item.rrname,
                "rrtype": item.rrtype,
                "rrvalue": item.rrvalue,
                "ttl": item.ttl,
                "value_kind": item.value_kind,
                "ip_class": item.ip_class,
                "raw_line": item.raw_line,
            }
            for item in obj.records.all()[:500]
        ]


class DnsRiskVerdictSerializer(serializers.ModelSerializer):
    evidence = serializers.SerializerMethodField()
    confidenceTier = serializers.SerializerMethodField()
    confidenceLabel = serializers.SerializerMethodField()
    methodCode = serializers.SerializerMethodField()
    methodLabel = serializers.SerializerMethodField()

    class Meta:
        model = DnsRiskVerdictLatest
        fields = (
            "id",
            "risk_type",
            "status",
            "severity",
            "confidenceTier",
            "confidenceLabel",
            "methodCode",
            "methodLabel",
            "summary_message",
            "detected_at",
            "snapshot_id",
            "rule_version",
            "confidence_tier",
            "review_status",
            "reviewed_at",
            "review_note",
            "evidence",
        )

    def get_evidence(self, obj):
        return obj.evidence

    def get_confidenceTier(self, obj):
        return get_risk_confidence_tier(obj.risk_type)

    def get_confidenceLabel(self, obj):
        return get_risk_confidence_label(obj.risk_type)

    def get_methodCode(self, obj):
        return get_method_code_by_risk(obj.risk_type)

    def get_methodLabel(self, obj):
        return get_method_label_by_code(get_method_code_by_risk(obj.risk_type))
