import datetime
import json

from django.test import TestCase, override_settings
from django.utils import timezone

from netprobe.models import NetProbeExecution, NetProbeNode, NetProbeRegion, NetProbeTask, ProbeAgent
from netprobe.services.scheduling import build_execution, get_region_pool_snapshot
from netprobe.tasks import _split_work_items_across_nodes, dispatch_probe_execution, get_batch_execution_nodes


def ensure_region():
    region, _ = NetProbeRegion.objects.get_or_create(
        code="global",
        defaults={
            "name": "Global",
            "display_order": 0,
            "is_active": True,
            "map_lng": 116.4,
            "map_lat": 39.9,
        },
    )
    return region


def create_node(code, transport, last_heartbeat, is_default=False, agent_code=""):
    region = ensure_region()
    node, _ = NetProbeNode.objects.update_or_create(
        code=code,
        defaults={
            "region": region,
            "name": code,
            "queue_name": "mqtt:%s" % code if transport == "mqtt" else code,
            "transport": transport,
            "status": NetProbeNode.STATUS_ONLINE,
            "last_heartbeat": last_heartbeat,
            "is_default": is_default,
            "is_schedulable": True,
            "agent_ref": agent_code or "",
            "broker_client_id": code,
            "capabilities_text": json.dumps(["http", "ping", "dns", "mtr", "traceroute"], ensure_ascii=False),
        },
    )
    if transport == "mqtt":
        ProbeAgent.objects.update_or_create(
            code=agent_code,
            defaults={
                "node": node,
                "runtime": "linux-docker",
                "version": "0.1.0",
                "broker_client_id": code,
                "certificate_fingerprint": "fingerprint-%s" % code,
                "certificate_subject": "CN=%s" % code,
                "status": "online",
                "is_enabled": True,
                "capabilities_text": json.dumps(["http", "ping", "dns", "mtr", "traceroute"], ensure_ascii=False),
                "runtime_meta_text": "{}",
                "last_seen_at": last_heartbeat,
                "last_event_at": last_heartbeat,
            },
        )
    return node


def create_task():
    task = NetProbeTask.objects.create(
        mode=NetProbeTask.MODE_ONCE,
        protocol=NetProbeTask.PROTOCOL_HTTP,
        target="https://example.com",
        target_display="example.com",
        source=NetProbeTask.SOURCE_PUBLIC,
    )
    task.set_region_codes(["global"])
    task.set_options({"method": "GET", "timeout": 5, "follow_redirects": True, "verify_tls": True})
    task.save(update_fields=["region_codes_text", "options_text", "update_time"])
    return task


class NetProbeSchedulingTests(TestCase):
    def test_build_execution_prefers_fresh_remote_node(self):
        now = timezone.now()
        create_node("local-fresh", "local", now, is_default=True)
        create_node("probe-remote-fresh", "mqtt", now, agent_code="remote-fresh")

        execution = build_execution(create_task())

        self.assertEqual(execution.region_results.get().node.code, "probe-remote-fresh")

    def test_build_execution_ignores_stale_remote_node(self):
        now = timezone.now()
        create_node(
            "probe-remote-stale",
            "mqtt",
            now - datetime.timedelta(hours=1),
            is_default=True,
            agent_code="remote-stale",
        )
        create_node("local-fresh", "local", now)

        execution = build_execution(create_task())

        self.assertEqual(execution.region_results.get().node.code, "local-fresh")

    def test_region_snapshot_does_not_count_stale_remote_node_as_online(self):
        create_node(
            "probe-remote-stale",
            "mqtt",
            timezone.now() - datetime.timedelta(hours=1),
            agent_code="remote-stale",
        )

        snapshot = get_region_pool_snapshot()
        global_region = next(item for item in snapshot if item["region"].code == "global")

        self.assertEqual(len(global_region["online_nodes"]), 0)
        self.assertEqual(len(global_region["online_remote_nodes"]), 0)

    def test_dispatch_probe_execution_fails_fast_for_stale_remote_node(self):
        create_node(
            "probe-remote-stale",
            "mqtt",
            timezone.now() - datetime.timedelta(hours=1),
            agent_code="remote-stale",
        )
        execution = build_execution(create_task())

        result = dispatch_probe_execution(execution.id)

        execution.refresh_from_db()
        region_result = execution.region_results.get()
        self.assertEqual(result["remoteJobs"], 0)
        self.assertEqual(execution.status, NetProbeExecution.STATUS_FAILED)
        self.assertEqual(region_result.status, region_result.STATUS_FAILED)
        self.assertEqual(region_result.error_code, "agent_unavailable")

    @override_settings(NETPROBE_BATCH_EXECUTION_MODE="hybrid")
    def test_batch_execution_nodes_prefer_online_remote_nodes_in_hybrid_mode(self):
        now = timezone.now()
        create_node("local-fresh", "local", now, is_default=True)
        create_node("probe-remote-fresh", "mqtt", now, agent_code="remote-fresh")

        nodes = get_batch_execution_nodes("global")

        self.assertEqual([node.code for node in nodes], ["probe-remote-fresh"])

    @override_settings(NETPROBE_BATCH_EXECUTION_MODE="hybrid")
    def test_batch_execution_nodes_fall_back_to_local_when_remote_is_stale(self):
        now = timezone.now()
        create_node("local-fresh", "local", now, is_default=True)
        create_node(
            "probe-remote-stale",
            "mqtt",
            now - datetime.timedelta(hours=1),
            agent_code="remote-stale",
        )

        nodes = get_batch_execution_nodes("global")

        self.assertEqual([node.code for node in nodes], ["local-fresh"])

    @override_settings(
        NETPROBE_BATCH_EXECUTION_MODE="hybrid",
    )
    def test_batch_execution_nodes_fall_back_to_local_when_remote_agent_is_offline(self):
        now = timezone.now()
        create_node("local-fresh", "local", now, is_default=True)
        create_node("probe-remote-fresh", "mqtt", now, agent_code="remote-fresh")
        ProbeAgent.objects.filter(code="remote-fresh").update(status="offline")

        nodes = get_batch_execution_nodes("global")

        self.assertEqual([node.code for node in nodes], ["local-fresh"])

    @override_settings(
        NETPROBE_BATCH_EXECUTION_MODE="mixed",
        NETPROBE_BATCH_REMOTE_NODE_WEIGHT=1,
        NETPROBE_BATCH_LOCAL_NODE_WEIGHT=1,
    )
    def test_batch_execution_nodes_include_local_and_remote_in_mixed_mode(self):
        now = timezone.now()
        create_node("local-fresh", "local", now, is_default=True)
        create_node("probe-remote-fresh", "mqtt", now, agent_code="remote-fresh")

        nodes = get_batch_execution_nodes("global")

        self.assertEqual([node.code for node in nodes], ["probe-remote-fresh", "local-fresh"])

    @override_settings(
        NETPROBE_BATCH_EXECUTION_MODE="mixed",
        NETPROBE_BATCH_REMOTE_NODE_WEIGHT=1,
        NETPROBE_BATCH_LOCAL_NODE_WEIGHT=1,
    )
    def test_batch_execution_nodes_in_mixed_mode_drop_stale_remote_nodes(self):
        now = timezone.now()
        create_node("local-fresh", "local", now, is_default=True)
        create_node(
            "probe-remote-stale",
            "mqtt",
            now - datetime.timedelta(hours=1),
            agent_code="remote-stale",
        )

        nodes = get_batch_execution_nodes("global")

        self.assertEqual([node.code for node in nodes], ["local-fresh"])

    @override_settings(
        NETPROBE_BATCH_EXECUTION_MODE="mixed",
        NETPROBE_BATCH_REMOTE_NODE_WEIGHT=1,
        NETPROBE_BATCH_LOCAL_NODE_WEIGHT=1,
    )
    def test_batch_execution_nodes_fall_back_to_global_local_when_region_remote_agent_is_offline(self):
        now = timezone.now()
        local = create_node("local-fresh", "local", now, is_default=True)
        remote = create_node("probe-remote-fresh", "mqtt", now, agent_code="remote-fresh")
        region, _ = NetProbeRegion.objects.get_or_create(
            code="north",
            defaults={
                "name": "North",
                "display_order": 1,
                "is_active": True,
                "map_lng": 120.0,
                "map_lat": 30.0,
            },
        )
        remote.region = region
        remote.save(update_fields=["region"])
        ProbeAgent.objects.filter(code="remote-fresh").update(status="offline")

        nodes = get_batch_execution_nodes("north")

        self.assertEqual([node.code for node in nodes], [local.code])

    @override_settings(
        NETPROBE_BATCH_EXECUTION_MODE="mixed",
        NETPROBE_BATCH_REMOTE_NODE_WEIGHT=2,
        NETPROBE_BATCH_LOCAL_NODE_WEIGHT=2,
    )
    def test_split_work_items_interleaves_weighted_nodes_in_mixed_mode(self):
        now = timezone.now()
        remote_a = create_node("probe-remote-a", "mqtt", now, agent_code="remote-a")
        remote_b = create_node("probe-remote-b", "mqtt", now, agent_code="remote-b")
        local = create_node("local-fresh", "local", now, is_default=True)
        work_items = [(index, "dns", {}) for index in range(6)]

        assignments = _split_work_items_across_nodes(work_items, [remote_a, remote_b, local])

        assignment_map = {node.code: [item[0] for item in node_items] for node, node_items in assignments}

        self.assertEqual(assignment_map["probe-remote-a"][:2], [0, 3])
        self.assertEqual(assignment_map["probe-remote-b"][:2], [1, 4])
        self.assertEqual(assignment_map["local-fresh"][:2], [2, 5])
