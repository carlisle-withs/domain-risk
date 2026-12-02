import json
import logging
import ssl
import threading
import time
from queue import Full, Queue

from django.conf import settings
from django.core.management.base import BaseCommand
from django.db import close_old_connections
from django.db.models import Count

try:
    import paho.mqtt.client as mqtt
except ImportError:  # pragma: no cover - import guarded for dev environments
    mqtt = None

from netprobe.models import ProbeJob
from netprobe.services.mqtt_bridge import (
    build_bridge_subscriptions,
    build_job_payload,
    dumps_payload,
    get_mqtt_runtime_config,
    parse_topic,
)
from netprobe.services.probe_control import (
    apply_probe_job_result,
    handle_agent_event_message,
    handle_agent_status_message,
    mark_agent_offline,
    mark_probe_job_published,
    requeue_stale_probe_jobs,
)


logger = logging.getLogger(__name__)


class ProbeResultProcessor(object):
    def __init__(self, worker_count=None, queue_size=None):
        self.worker_count = max(1, int(worker_count or getattr(settings, "PROBE_MQTT_RESULT_WORKERS", 8)))
        default_queue_size = max(self.worker_count * 128, 1024)
        self.queue = Queue(maxsize=max(1, int(queue_size or getattr(settings, "PROBE_MQTT_RESULT_QUEUE_SIZE", default_queue_size))))
        self._threads = []

    def start(self):
        if self._threads:
            return
        for index in range(self.worker_count):
            worker = threading.Thread(
                target=self._worker_loop,
                name="mqtt-result-%s" % (index + 1),
                daemon=True,
            )
            worker.start()
            self._threads.append(worker)

    def stop(self):
        for _worker in self._threads:
            self.queue.put(None)
        for worker in self._threads:
            worker.join(timeout=5)
        self._threads = []
        close_old_connections()

    def submit(self, payload, agent_code):
        try:
            self.queue.put((payload, agent_code), timeout=0.2)
            return
        except Full:
            logger.warning("mqtt result queue full, applying payload inline for agent=%s", agent_code)
        self._apply(payload, agent_code)

    def _worker_loop(self):
        close_old_connections()
        while True:
            item = self.queue.get()
            try:
                if item is None:
                    return
                payload, agent_code = item
                self._apply(payload, agent_code)
            finally:
                close_old_connections()
                self.queue.task_done()

    @staticmethod
    def _apply(payload, agent_code):
        try:
            apply_probe_job_result(payload, agent_code=agent_code)
        except Exception:
            logger.exception("failed to apply probe job result for agent=%s", agent_code)


class Command(BaseCommand):
    help = "Run MQTT bridge for remote probe agents."

    def add_arguments(self, parser):
        parser.add_argument("--once", action="store_true", help="Publish queued jobs once and exit.")
        parser.add_argument("--poll-interval", type=float, default=None, help="Queue publish loop interval in seconds.")
        parser.add_argument("--publish-limit", type=int, default=None, help="Max queued jobs published per loop.")
        parser.add_argument("--requeue-interval", type=float, default=10.0, help="Lease recovery interval in seconds.")

    def handle(self, *args, **options):
        if mqtt is None:
            raise RuntimeError("paho-mqtt is required to run mqtt_bridge")

        runtime = get_mqtt_runtime_config()
        qos = runtime["qos"]
        poll_interval = options["poll_interval"]
        if poll_interval is None:
            poll_interval = float(getattr(settings, "PROBE_MQTT_PUBLISH_POLL_INTERVAL_SECONDS", 1.0))
        publish_limit = options["publish_limit"]
        if publish_limit is None:
            publish_limit = int(getattr(settings, "PROBE_MQTT_PUBLISH_BATCH_SIZE", 20))
        result_processor = ProbeResultProcessor()
        result_processor.start()
        client_id = getattr(settings, "PROBE_MQTT_BRIDGE_CLIENT_ID", "netprobe-bridge")
        client = mqtt.Client(client_id=client_id, transport="websockets")
        username = getattr(settings, "PROBE_MQTT_USERNAME", "")
        password = getattr(settings, "PROBE_MQTT_PASSWORD", "")
        if username:
            client.username_pw_set(username, password=password or None)
        client.ws_set_options(path=runtime["path"])

        if runtime["tls"]:
            tls_kwargs = {"cert_reqs": ssl.CERT_REQUIRED}
            if runtime["caCert"]:
                tls_kwargs["ca_certs"] = runtime["caCert"]
            if runtime["clientCert"] and runtime["clientKey"]:
                tls_kwargs["certfile"] = runtime["clientCert"]
                tls_kwargs["keyfile"] = runtime["clientKey"]
            client.tls_set(**tls_kwargs)

        def on_connect(_client, _userdata, _flags, rc):
            if rc != 0:
                logger.error("mqtt bridge connect failed: rc=%s", rc)
                return
            for topic, sub_qos in build_bridge_subscriptions():
                _client.subscribe(topic, qos=sub_qos)
            logger.info("mqtt bridge connected to %s:%s", runtime["host"], runtime["port"])

        def on_disconnect(_client, _userdata, rc):
            logger.warning("mqtt bridge disconnected: rc=%s", rc)

        def on_message(_client, _userdata, msg):
            topic_info = parse_topic(msg.topic)
            try:
                payload = json.loads((msg.payload or b"{}").decode("utf-8"))
            except ValueError:
                logger.warning("invalid mqtt payload on %s", msg.topic)
                return

            kind = topic_info.get("kind")
            agent_code = topic_info.get("agent_code")
            if kind == "status":
                status_value = payload.get("status") or payload.get("state")
                if status_value == "offline":
                    mark_agent_offline(agent_code, payload.get("message") or "offline")
                else:
                    handle_agent_status_message(agent_code, payload)
                return
            if kind == "events":
                handle_agent_event_message(agent_code, payload)
                return
            if kind == "results":
                result_processor.submit(payload, agent_code)
                return

        client.on_connect = on_connect
        client.on_disconnect = on_disconnect
        client.on_message = on_message
        client.connect(runtime["host"], runtime["port"], keepalive=runtime["keepalive"])
        client.loop_start()

        try:
            if options["once"]:
                published = self.publish_queued_jobs(client, qos=qos, limit=publish_limit)
                self.stdout.write(self.style.SUCCESS("published %s queued jobs" % published))
                return

            last_requeue_at = 0.0
            while True:
                self.publish_queued_jobs(client, qos=qos, limit=publish_limit)
                current = time.time()
                if current - last_requeue_at >= options["requeue_interval"]:
                    requeue_stale_probe_jobs()
                    last_requeue_at = current
                time.sleep(max(poll_interval, 0.05))
        finally:
            client.loop_stop()
            client.disconnect()
            result_processor.stop()

    @staticmethod
    def publish_queued_jobs(client, qos=1, limit=20):
        inflight_limit = max(1, int(getattr(settings, "PROBE_AGENT_MAX_INFLIGHT_JOBS", 4)))
        fetch_limit = max(limit, limit * 2, inflight_limit * 4)
        inflight_counts = {
            item["agent_id"]: item["count"]
            for item in ProbeJob.objects.filter(status__in=[ProbeJob.STATUS_PUBLISHED, ProbeJob.STATUS_RUNNING])
            .values("agent_id")
            .annotate(count=Count("id"))
        }
        jobs = list(
            ProbeJob.objects.select_related("agent")
            .filter(status=ProbeJob.STATUS_QUEUED)
            .exclude(publish_topic__startswith="celery://")
            .order_by("agent_id", "id")[:fetch_limit]
        )
        published = 0
        for job in jobs:
            agent_id = job.agent_id
            current_inflight = inflight_counts.get(agent_id, 0)
            if current_inflight >= inflight_limit:
                continue
            payload = job.payload or build_job_payload(job)
            if not job.payload:
                job.set_payload(payload)
                job.save(update_fields=["payload_text", "update_time"])
            info = client.publish(job.publish_topic, dumps_payload(payload), qos=qos)
            rc = getattr(info, "rc", 0)
            if rc == mqtt.MQTT_ERR_SUCCESS:
                mark_probe_job_published(job)
                published += 1
                inflight_counts[agent_id] = current_inflight + 1
            else:
                mark_probe_job_published(job, "mqtt publish rc=%s" % rc)
            if published >= limit:
                break
        return published
