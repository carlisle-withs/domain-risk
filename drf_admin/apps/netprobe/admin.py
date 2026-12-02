from django.contrib import admin

from netprobe import models


@admin.register(models.NetProbeRegion)
class NetProbeRegionAdmin(admin.ModelAdmin):
    list_display = ("code", "name", "display_order", "is_active")
    list_filter = ("is_active",)
    search_fields = ("code", "name")


@admin.register(models.NetProbeNode)
class NetProbeNodeAdmin(admin.ModelAdmin):
    list_display = (
        "code",
        "name",
        "region",
        "transport",
        "status",
        "is_schedulable",
        "is_default",
        "agent_ref",
        "last_heartbeat",
    )
    list_filter = ("transport", "status", "is_default", "is_schedulable")
    search_fields = ("code", "name", "queue_name", "host", "public_ip")


@admin.register(models.NetProbeTask)
class NetProbeTaskAdmin(admin.ModelAdmin):
    list_display = ("task_no", "mode", "protocol", "target", "status", "is_enabled", "created_by", "next_run_at")
    list_filter = ("mode", "protocol", "status", "is_enabled")
    search_fields = ("task_no", "target", "target_display")


@admin.register(models.NetProbeExecution)
class NetProbeExecutionAdmin(admin.ModelAdmin):
    list_display = ("execution_no", "task", "trigger_type", "status", "success_region_count", "total_region_count")
    list_filter = ("trigger_type", "status")
    search_fields = ("execution_no", "summary_message")


@admin.register(models.NetProbeBatchTask)
class NetProbeBatchTaskAdmin(admin.ModelAdmin):
    list_display = (
        "task_no",
        "protocol",
        "input_mode",
        "status",
        "valid_target_count",
        "invalid_target_count",
        "duplicate_count",
        "created_by",
    )
    list_filter = ("protocol", "input_mode", "status")
    search_fields = ("task_no", "source_file_name")


@admin.register(models.NetProbeBatchExecution)
class NetProbeBatchExecutionAdmin(admin.ModelAdmin):
    list_display = ("execution_no", "task", "status", "success_count", "failed_count", "availability_ratio")
    list_filter = ("status",)
    search_fields = ("execution_no", "summary_message")


@admin.register(models.ProbeAgent)
class ProbeAgentAdmin(admin.ModelAdmin):
    list_display = ("code", "version", "runtime", "status", "is_enabled", "node", "last_seen_at", "last_job_at")
    list_filter = ("status", "is_enabled", "runtime")
    search_fields = ("code", "version", "broker_client_id", "certificate_subject", "certificate_fingerprint")


@admin.register(models.ProbeJob)
class ProbeJobAdmin(admin.ModelAdmin):
    list_display = ("job_no", "agent", "kind", "status", "chunk_index", "total_steps", "retry_count", "published_at", "finished_at")
    list_filter = ("kind", "status")
    search_fields = ("job_no", "agent__code", "last_error")


@admin.register(models.ProbeJobStep)
class ProbeJobStepAdmin(admin.ModelAdmin):
    list_display = ("id", "job", "sequence", "protocol", "target", "status", "result_code", "latency_ms")
    list_filter = ("protocol", "status")
    search_fields = ("target", "resolved_target", "result_code", "error_code")
