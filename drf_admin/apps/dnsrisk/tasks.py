import os

from celery import shared_task

from dnsrisk.services import run_due_monitor_profiles, run_trust_build_job_sync, start_scan_job


@shared_task(name="dnsrisk.tasks.run_trust_build_job")
def run_trust_build_job(job_id):
    run_trust_build_job_sync(job_id)
    return {"jobId": int(job_id), "status": "completed"}


@shared_task(name="dnsrisk.tasks.run_due_monitor_profiles")
def run_due_monitor_profiles_task(environment=""):
    disabled = str(os.getenv("DNSRISK_DISABLE_GLOBAL_MONITOR_BEAT", "")).strip().lower() in {"1", "true", "yes", "on"}
    if disabled and not environment:
        return {
            "triggeredCount": 0,
            "skippedCount": 0,
            "failedCount": 0,
            "triggered": [],
            "failed": [],
            "disabled": True,
        }
    return run_due_monitor_profiles(environment=environment or "")


@shared_task(name="dnsrisk.tasks.start_scan_job")
def start_scan_job_task(job_id):
    started = start_scan_job(int(job_id))
    return {"jobId": int(job_id), "started": bool(started)}


@shared_task(name="dnsrisk.tasks.run_intel_export_job")
def run_intel_export_job(job_id):
    from dnsrisk.intel_open import run_intel_export_job_sync

    job = run_intel_export_job_sync(job_id)
    return {"jobId": int(job_id), "status": job.status if job else "missing"}


@shared_task(name="dnsrisk.tasks.run_intel_scan_task")
def run_intel_scan_task(task_id):
    from dnsrisk.intel_scan import run_intel_scan_task_sync

    task = run_intel_scan_task_sync(task_id)
    return {"taskId": int(task_id), "status": task.status if task else "missing"}
