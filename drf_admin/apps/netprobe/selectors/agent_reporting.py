from django.db.models import OuterRef, Subquery

from netprobe.models import ProbeAgent, ProbeJob


def build_agent_payload(agent, latest_job=None):
    if latest_job is None:
        latest_job = agent.jobs.order_by("-id").first()
    node = agent.node
    return {
        "id": agent.id,
        "code": agent.code,
        "runtime": agent.runtime,
        "version": agent.version,
        "status": agent.status,
        "isEnabled": agent.is_enabled,
        "brokerClientId": agent.broker_client_id,
        "certificateFingerprint": agent.certificate_fingerprint,
        "certificateSubject": agent.certificate_subject,
        "capabilities": agent.capabilities,
        "runtimeMeta": agent.runtime_meta,
        "lastSeenAt": agent.last_seen_at,
        "lastEventAt": agent.last_event_at,
        "lastJobAt": agent.last_job_at,
        "lastError": agent.last_error,
        "node": {
            "id": node.id if node else None,
            "code": node.code if node else "",
            "name": node.name if node else "",
            "transport": node.transport if node else "",
            "status": node.status if node else "",
            "isSchedulable": node.is_schedulable if node else False,
            "regionCode": node.region.code if node and node.region else "",
            "regionName": node.region.name if node and node.region else "",
            "publicIp": node.public_ip if node else None,
            "host": node.host if node else "",
            "lastHeartbeat": node.last_heartbeat if node else None,
        },
        "latestJob": {
            "jobNo": latest_job.job_no,
            "status": latest_job.status,
            "kind": latest_job.kind,
            "publishedAt": latest_job.published_at,
            "startedAt": latest_job.started_at,
            "finishedAt": latest_job.finished_at,
            "retryCount": latest_job.retry_count,
            "lastError": latest_job.last_error,
        }
        if latest_job
        else None,
    }


def build_agents_payload():
    latest_job_id = ProbeJob.objects.filter(agent_id=OuterRef("pk")).order_by("-id").values("id")[:1]
    agents = list(
        ProbeAgent.objects.select_related("node", "node__region")
        .annotate(latest_job_id=Subquery(latest_job_id))
        .order_by("code")
    )
    latest_job_ids = [agent.latest_job_id for agent in agents if agent.latest_job_id]
    latest_jobs_by_agent = {}
    if latest_job_ids:
        latest_jobs = ProbeJob.objects.filter(id__in=latest_job_ids)
        for job in latest_jobs:
            latest_jobs_by_agent[job.agent_id] = job
    return [build_agent_payload(agent, latest_jobs_by_agent.get(agent.id)) for agent in agents]
