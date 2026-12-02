import json
import logging
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from queue import Full, Queue

import paho.mqtt.client as mqtt
import requests

from .config import AgentConfig
from .tasks import execute_probe_job
from .step_execution import build_failed_step_result, execute_step_payload


logger = logging.getLogger(__name__)


def utc_now():
    return datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


class ProbeAgentRuntime(object):
    def __init__(self, config=None):
        self.config = config or AgentConfig()
        self.runtime_config = {}
        self.client = None
        self._state_lock = threading.RLock()
        self._queued_job_ids = set()
        self._active_job_ids = set()
        self._job_queue = None
        self._job_workers = []
        self._step_executor = None

    def _runtime_int(self, response_key, config_attr, default, minimum=1):
        raw_value = self.runtime_config.get(response_key)
        if raw_value is None:
            raw_value = getattr(self.config, config_attr, default)
        try:
            return max(minimum, int(raw_value))
        except (TypeError, ValueError):
            return max(minimum, int(default))

    def _job_worker_count(self):
        return self._runtime_int("jobWorkers", "job_workers", 2)

    def _step_worker_count(self):
        return self._runtime_int("stepWorkers", "step_workers", 32)

    def _job_queue_size(self):
        return self._runtime_int("jobQueueSize", "job_queue_size", 32)

    def _execution_backend(self):
        return str(self.runtime_config.get("executionBackend") or self.config.execution_backend or "celery").lower()

    def _celery_queue(self):
        return str(self.runtime_config.get("celeryQueue") or self.config.celery_queue or "probe-agent")

    def _celery_concurrency(self):
        return self._runtime_int("celeryConcurrency", "celery_concurrency", self._step_worker_count())

    def _celery_task_timeout(self):
        return self._runtime_int("celeryTaskTimeoutSec", "celery_task_timeout", 120)

    def _runtime_meta(self):
        return {
            "platform": self.config.runtime,
            "executionBackend": self._execution_backend(),
            "jobWorkers": self._job_worker_count(),
            "stepWorkers": self._step_worker_count(),
            "jobQueueSize": self._job_queue_size(),
            "celeryQueue": self._celery_queue(),
            "celeryConcurrency": self._celery_concurrency(),
            "celeryPool": self.config.celery_pool,
        }

    def _active_snapshot(self):
        with self._state_lock:
            active_job_ids = sorted(self._active_job_ids)
            queued_job_count = len(self._queued_job_ids)
        return active_job_ids, queued_job_count

    def _ensure_worker_pool(self):
        if self._job_queue is None:
            self._job_queue = Queue(maxsize=self._job_queue_size())
        if self._execution_backend() != "celery" and self._step_executor is None:
            self._step_executor = ThreadPoolExecutor(
                max_workers=self._step_worker_count(),
                thread_name_prefix="probe-step",
            )
        if not self._job_workers:
            for index in range(self._job_worker_count()):
                worker = threading.Thread(
                    target=self._job_worker_loop,
                    name="probe-job-%s" % (index + 1),
                    daemon=True,
                )
                worker.start()
                self._job_workers.append(worker)

    def _job_worker_loop(self):
        while True:
            payload = self._job_queue.get()
            try:
                self._process_job(payload)
            except Exception as exc:  # pragma: no cover - last-resort safety net
                self._publish_event("job-worker-error", str(exc), level="error")
            finally:
                self._job_queue.task_done()

    def _mark_job_started(self, job_id):
        with self._state_lock:
            self._queued_job_ids.discard(job_id)
            self._active_job_ids.add(job_id)
        self._publish_status(retain=False)

    def _mark_job_finished(self, job_id):
        with self._state_lock:
            self._queued_job_ids.discard(job_id)
            self._active_job_ids.discard(job_id)
        self._publish_status(retain=False)

    def register(self):
        payload = {
            "agent_code": self.config.agent_code,
            "version": self.config.version,
            "region": self.config.region,
            "capabilities": self.config.capabilities,
            "runtime": self.config.runtime,
            "public_ip": self.config.public_ip or None,
            "host": self.config.host,
            "broker_client_id": self.config.broker_client_id,
            "runtime_meta": self._runtime_meta(),
        }
        response = requests.post(
            self.config.register_url,
            json=payload,
            headers={"X-Probe-Token": self.config.register_token} if self.config.register_token else None,
            verify=self.config.request_verify,
            cert=self.config.request_cert,
            timeout=15,
        )
        response.raise_for_status()
        payload = response.json()
        if isinstance(payload, dict) and "broker" not in payload and isinstance(payload.get("data"), dict):
            payload = payload["data"]
        if not isinstance(payload, dict) or "broker" not in payload:
            raise ValueError("invalid register response: missing broker")
        self.runtime_config = payload
        return self.runtime_config

    def _results_topic(self, job_id):
        base_topic = self.runtime_config["topics"]["results"].rstrip("/")
        return "%s/%s" % (base_topic, job_id)

    def _publish_status(self, extra=None, retain=True):
        if not self.client:
            return
        active_job_ids, queued_job_count = self._active_snapshot()
        payload = {
            "agentCode": self.config.agent_code,
            "status": "online",
            "version": self.config.version,
            "runtime": self.config.runtime,
            "host": self.config.host,
            "publicIp": self.config.public_ip,
            "brokerClientId": self.runtime_config.get("mqttClientId") or self.config.broker_client_id,
            "capabilities": self.config.capabilities,
            "runtimeMeta": self._runtime_meta(),
            "activeJobCount": len(active_job_ids),
            "queuedJobCount": queued_job_count,
        }
        if active_job_ids:
            payload["currentJobId"] = active_job_ids[0]
            payload["currentJobIds"] = active_job_ids
        if extra:
            payload.update(extra)
        self.client.publish(
            self.runtime_config["topics"]["status"],
            json.dumps(payload, ensure_ascii=False),
            qos=self.runtime_config["broker"].get("qos", 1),
            retain=retain,
        )

    def _publish_event(self, event_name, message="", level="info"):
        if not self.client:
            return
        payload = {
            "event": event_name,
            "level": level,
            "message": message,
            "agentCode": self.config.agent_code,
            "at": utc_now(),
        }
        self.client.publish(
            self.runtime_config["topics"]["events"],
            json.dumps(payload, ensure_ascii=False),
            qos=self.runtime_config["broker"].get("qos", 1),
        )

    def _handle_control_message(self, payload):
        command = payload.get("command") or payload.get("action") or ""
        if command == "reconnect":
            self._publish_event("reconnect", "received reconnect command")
            self.client.reconnect()
            return
        if command == "reload-config":
            self._publish_event("reload-config", "re-registering controller config")
            self.register()
            return
        self._publish_event("control", "ignored command %s" % command)

    def _execute_step(self, step):
        return execute_step_payload(step)

    def _execute_steps_via_thread_pool(self, steps):
        result_steps = [None] * len(steps)
        success_count = 0
        if len(steps) == 1:
            result_steps[0] = self._execute_step(steps[0])
            success_count = 1 if result_steps[0]["success"] else 0
            return {
                "startedAt": utc_now(),
                "finishedAt": utc_now(),
                "steps": result_steps,
                "summary": {
                    "totalSteps": len(result_steps),
                    "successSteps": success_count,
                    "failedSteps": len(result_steps) - success_count,
                },
            }

        future_map = {
            self._step_executor.submit(self._execute_step, step): index
            for index, step in enumerate(steps)
        }
        for future in as_completed(future_map):
            index = future_map[future]
            try:
                result_step = future.result()
            except Exception as exc:  # pragma: no cover - executor should already be safe
                result_step = build_failed_step_result(steps[index], "agent_execute_error", exc)
            result_steps[index] = result_step
            if result_step["success"]:
                success_count += 1
        return {
            "startedAt": utc_now(),
            "finishedAt": utc_now(),
            "steps": result_steps,
            "summary": {
                "totalSteps": len(result_steps),
                "successSteps": success_count,
                "failedSteps": len(result_steps) - success_count,
            },
        }

    def _execute_steps_via_celery(self, job_id, steps):
        async_result = execute_probe_job.apply_async(
            kwargs={
                "job_id": job_id,
                "steps": steps,
                "step_workers": min(len(steps), self._step_worker_count()),
            },
            queue=self._celery_queue(),
            routing_key=self._celery_queue(),
        )
        try:
            payload = async_result.get(timeout=self._celery_task_timeout(), propagate=True) or {}
        except Exception as exc:
            result_steps = [build_failed_step_result(step, "agent_execute_error", exc) for step in steps]
            return {
                "startedAt": utc_now(),
                "finishedAt": utc_now(),
                "steps": result_steps,
                "summary": {
                    "totalSteps": len(result_steps),
                    "successSteps": 0,
                    "failedSteps": len(result_steps),
                },
            }
        finally:
            try:
                async_result.forget()
            except Exception:  # pragma: no cover - broker/backend cleanup best-effort only
                pass

        result_steps = payload.get("steps") or []
        if len(result_steps) != len(steps):
            result_steps = [build_failed_step_result(step, "agent_result_mismatch", "step result count mismatch") for step in steps]
        success_count = len([item for item in result_steps if item.get("success")])
        summary = payload.get("summary") or {}
        return {
            "startedAt": payload.get("startedAt") or utc_now(),
            "finishedAt": payload.get("finishedAt") or utc_now(),
            "steps": result_steps,
            "summary": {
                "totalSteps": len(result_steps),
                "successSteps": int(summary.get("successSteps", success_count)),
                "failedSteps": int(summary.get("failedSteps", len(result_steps) - success_count)),
            },
        }

    def _process_job(self, payload):
        job_id = payload.get("jobId")
        steps = payload.get("steps") or []
        if not job_id or not steps:
            self._publish_event("job-invalid", "empty job payload", level="error")
            return
        self._mark_job_started(job_id)
        if self._execution_backend() == "celery":
            result_payload = self._execute_steps_via_celery(job_id, steps)
        else:
            result_payload = self._execute_steps_via_thread_pool(steps)
        try:
            self.client.publish(
                self._results_topic(job_id),
                json.dumps(
                    {
                        "jobId": job_id,
                        "agentCode": self.config.agent_code,
                        "startedAt": result_payload.get("startedAt") or utc_now(),
                        "finishedAt": result_payload.get("finishedAt") or utc_now(),
                        "steps": result_payload.get("steps") or [],
                        "summary": result_payload.get("summary") or {},
                    },
                    ensure_ascii=False,
                ),
                qos=self.runtime_config["broker"].get("qos", 1),
            )
        finally:
            self._mark_job_finished(job_id)

    def _enqueue_job(self, payload):
        job_id = payload.get("jobId")
        if not job_id:
            self._publish_event("job-invalid", "missing jobId", level="error")
            return
        with self._state_lock:
            if job_id in self._queued_job_ids or job_id in self._active_job_ids:
                self._publish_event("job-duplicate", "ignored duplicate job %s" % job_id)
                return
            self._queued_job_ids.add(job_id)
        try:
            self._job_queue.put(payload, timeout=2)
        except Full:
            with self._state_lock:
                self._queued_job_ids.discard(job_id)
            self._publish_event("job-queue-full", "job queue full for %s" % job_id, level="error")

    def connect(self):
        if not self.runtime_config:
            self.register()
        self._ensure_worker_pool()
        broker = self.runtime_config["broker"]
        client_id = self.runtime_config.get("mqttClientId") or self.config.broker_client_id
        self.client = mqtt.Client(client_id=client_id, transport=broker.get("transport") or "websockets")
        if broker.get("username"):
            self.client.username_pw_set(broker.get("username"), password=broker.get("password") or None)
        self.client.ws_set_options(path=broker.get("path") or "/mqtt")
        if broker.get("tls"):
            tls_kwargs = {"cert_reqs": ssl.CERT_REQUIRED}
            if self.config.ca_cert:
                tls_kwargs["ca_certs"] = self.config.ca_cert
            if self.config.client_cert and self.config.client_key:
                tls_kwargs["certfile"] = self.config.client_cert
                tls_kwargs["keyfile"] = self.config.client_key
            self.client.tls_set(**tls_kwargs)

        offline_payload = json.dumps(
            {
                "agentCode": self.config.agent_code,
                "status": "offline",
                "message": "lwt",
                "at": utc_now(),
            },
            ensure_ascii=False,
        )
        self.client.will_set(
            self.runtime_config["topics"]["status"],
            offline_payload,
            qos=broker.get("qos", 1),
            retain=True,
        )

        def on_connect(_client, _userdata, _flags, rc):
            if rc != 0:
                logger.error("probe agent connect failed: %s", rc)
                return
            _client.subscribe(self.runtime_config["topics"]["jobs"], qos=broker.get("qos", 1))
            _client.subscribe(self.runtime_config["topics"]["control"], qos=broker.get("qos", 1))
            self._publish_status()
            self._publish_event("connected", "probe agent connected")

        def on_message(_client, _userdata, msg):
            try:
                payload = json.loads((msg.payload or b"{}").decode("utf-8"))
            except ValueError:
                self._publish_event("invalid-message", "json decode failed", level="error")
                return
            if msg.topic == self.runtime_config["topics"]["jobs"]:
                self._enqueue_job(payload)
                return
            if msg.topic == self.runtime_config["topics"]["control"]:
                self._handle_control_message(payload)

        self.client.on_connect = on_connect
        self.client.on_message = on_message
        self.client.connect(broker["host"], int(broker["port"]), keepalive=int(broker.get("keepalive") or 60))

    def run_forever(self):
        self.connect()
        self.client.loop_start()
        try:
            while True:
                time.sleep(max(self.runtime_config.get("heartbeatIntervalSec", 30), 5))
                self._publish_status()
        finally:
            self.client.loop_stop()
            self.client.disconnect()
