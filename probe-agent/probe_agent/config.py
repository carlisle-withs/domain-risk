import os
import socket


class AgentConfig(object):
    def __init__(self):
        self.agent_code = os.getenv("PROBE_AGENT_CODE", "probe-agent-001")
        self.version = os.getenv("PROBE_AGENT_VERSION", "0.1.0")
        self.region = os.getenv("PROBE_AGENT_REGION", "global")
        self.runtime = os.getenv("PROBE_AGENT_RUNTIME", "linux-docker")
        self.public_ip = os.getenv("PROBE_AGENT_PUBLIC_IP", "")
        self.host = os.getenv("PROBE_AGENT_HOST", socket.gethostname())
        self.broker_client_id = os.getenv("PROBE_AGENT_CLIENT_ID", "probe-%s" % self.agent_code)
        self.register_url = os.getenv(
            "PROBE_CONTROLLER_REGISTER_URL",
            "https://controller.example.com/api/probe-agents/register",
        )
        self.register_token = os.getenv("PROBE_REGISTER_TOKEN", "")
        self.verify_tls = os.getenv("PROBE_VERIFY_TLS", "true").lower() == "true"
        self.ca_cert = os.getenv("PROBE_CA_CERT", "")
        self.client_cert = os.getenv("PROBE_CLIENT_CERT", "")
        self.client_key = os.getenv("PROBE_CLIENT_KEY", "")
        self.job_workers = int(os.getenv("PROBE_AGENT_JOB_WORKERS", "16"))
        self.step_workers = int(os.getenv("PROBE_AGENT_STEP_WORKERS", "8"))
        self.job_queue_size = int(os.getenv("PROBE_AGENT_JOB_QUEUE_SIZE", "32"))
        self.execution_backend = os.getenv("PROBE_AGENT_EXECUTION_BACKEND", "celery").lower()
        self.celery_queue = os.getenv("PROBE_AGENT_CELERY_QUEUE", "probe-agent-%s" % self.agent_code)
        self.celery_pool = os.getenv("PROBE_AGENT_CELERY_POOL", "prefork")
        self.celery_concurrency = int(
            os.getenv("PROBE_AGENT_CELERY_CONCURRENCY", str(max(self.step_workers, 1)))
        )
        self.celery_task_timeout = int(os.getenv("PROBE_AGENT_CELERY_TASK_TIMEOUT", "600"))
        self.celery_prefetch_multiplier = int(os.getenv("PROBE_AGENT_CELERY_PREFETCH_MULTIPLIER", "1"))
        # 生成到 .env 里的值可能是空串，空串也按"未配置"处理，退回上一级
        self.celery_broker_url = (
            os.getenv("PROBE_AGENT_CELERY_BROKER_URL")
            or os.getenv("CELERY_BROKER_URL")
            or "redis://127.0.0.1:6379/5"
        )
        self.celery_result_backend = (
            os.getenv("PROBE_AGENT_CELERY_RESULT_BACKEND")
            or os.getenv("CELERY_RESULT_BACKEND")
            or self.celery_broker_url
        )
        self.capabilities = ["http", "ping", "dns", "mtr", "traceroute"]

    @property
    def request_cert(self):
        if self.client_cert and self.client_key:
            return (self.client_cert, self.client_key)
        return None

    @property
    def request_verify(self):
        if not self.verify_tls:
            return False
        return self.ca_cert or True
