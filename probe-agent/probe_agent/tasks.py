from .celery_app import app
from .step_execution import execute_job_payload, execute_step_payload


@app.task(name="probe_agent.execute_probe_step")
def execute_probe_step(step):
    return execute_step_payload(step or {})


@app.task(name="probe_agent.execute_probe_job")
def execute_probe_job(job_id=None, steps=None, step_workers=1):
    return execute_job_payload(job_id or "", steps or [], step_workers=step_workers)
