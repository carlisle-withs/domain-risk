import functools
import os
import subprocess
import tempfile
from unittest import mock

from django.test import SimpleTestCase

from netprobe.services import executors

ROUTE_TABLE = (
    "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
    "wlx0\t0001C0AC\t00000000\t0001\t0\t0\t600\t0000FFFF\t0\t0\t0\n"
    "tun0\t00000000\t00000000\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
    "wlx0\t00000000\t01C00A0A\t0003\t0\t0\t600\t00000000\t0\t0\t0\n"
)


class _FakeSocket:
    def __init__(self, address):
        self._address = address

    def connect(self, address):
        return None

    def getsockname(self):
        return (self._address, 40000)

    def close(self):
        return None


class ProbeSourceAddressTests(SimpleTestCase):
    def setUp(self):
        executors._probe_source_cache.update(address="", expires_at=0.0)
        self._env = mock.patch.dict(os.environ)
        self._env.start()
        os.environ.pop(executors.PROBE_BIND_SOURCE_ENV, None)
        os.environ.pop(executors.PROBE_SOURCE_ADDRESS_ENV, None)

    def tearDown(self):
        self._env.stop()
        executors._probe_source_cache.update(address="", expires_at=0.0)

    def _run_with_gateway(self, route_text, sockname):
        with tempfile.NamedTemporaryFile("w", suffix=".route", delete=False) as handle:
            handle.write(route_text)
            path = handle.name
        try:
            with mock.patch.object(executors.socket, "socket", return_value=_FakeSocket(sockname)):
                return executors.get_probe_source_address(), executors._default_route_gateway(path)
        finally:
            os.unlink(path)

    def test_default_route_gateway_is_little_endian_and_skips_gatewayless_default(self):
        with tempfile.NamedTemporaryFile("w", suffix=".route", delete=False) as handle:
            handle.write(ROUTE_TABLE)
            path = handle.name
        try:
            self.assertEqual(executors._default_route_gateway(path), "10.10.192.1")
        finally:
            os.unlink(path)

    def test_default_route_gateway_missing_or_unreadable_returns_empty(self):
        self.assertEqual(executors._default_route_gateway("/nonexistent/route/file"), "")
        with tempfile.NamedTemporaryFile("w", suffix=".route", delete=False) as handle:
            handle.write("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n")
            path = handle.name
        try:
            self.assertEqual(executors._default_route_gateway(path), "")
        finally:
            os.unlink(path)

    def test_source_address_comes_from_kernel_route_selection(self):
        address, gateway = self._run_with_gateway(ROUTE_TABLE, "10.0.0.7")
        self.assertEqual(gateway, "10.10.192.1")
        self.assertEqual(address, "10.0.0.7")

    def test_source_address_rejects_fake_ip_range(self):
        address, _ = self._run_with_gateway(ROUTE_TABLE, "198.18.0.1")
        self.assertEqual(address, "")

    def test_source_address_is_empty_without_default_route(self):
        with mock.patch.object(executors, "_default_route_gateway", return_value=""):
            self.assertEqual(executors.get_probe_source_address(), "")

    def test_switch_and_override(self):
        os.environ[executors.PROBE_SOURCE_ADDRESS_ENV] = "192.0.2.9"
        self.assertEqual(executors.get_probe_source_address(), "192.0.2.9")
        os.environ[executors.PROBE_BIND_SOURCE_ENV] = "false"
        self.assertEqual(executors.get_probe_source_address(), "")

    def test_probe_source_for_only_binds_ipv4_literals(self):
        with mock.patch.object(executors, "get_probe_source_address", return_value="10.0.0.7"):
            self.assertEqual(executors.probe_source_for("8.8.8.8"), "10.0.0.7")
            self.assertEqual(executors.probe_source_for("8.8.8.8:53"), "")
            self.assertEqual(executors.probe_source_for("2001:db8::1"), "")
            self.assertEqual(executors.probe_source_for("dns.example.com"), "")
            self.assertEqual(executors.probe_source_for(""), "")

    def test_bound_resolver_passes_source_to_every_query(self):
        with mock.patch.object(executors, "get_probe_source_address", return_value="10.0.0.7"):
            resolver = executors.make_bound_resolver("8.8.8.8", 53, 3)
            self.assertEqual(resolver.nameservers, ["8.8.8.8"])
            self.assertEqual(resolver.port, 53)
            self.assertEqual(resolver.resolve.keywords, {"source": "10.0.0.7", "source_port": 0})

            ipv6_resolver = executors.make_bound_resolver("2001:db8::1", 53, 3)
            self.assertNotIsInstance(ipv6_resolver.resolve, functools.partial)

    def test_ping_command_binds_source_for_ipv4_target(self):
        completed = subprocess.CompletedProcess([], 0, stdout="", stderr="")
        with mock.patch.object(executors, "get_probe_source_address", return_value="10.0.0.7"):
            with mock.patch.object(executors.subprocess, "run", return_value=completed) as run:
                executors.execute_ping_probe("223.5.5.5", {"count": 2, "timeout": 1})
                self.assertEqual(run.call_args.args[0][-3:], ["-I", "10.0.0.7", "223.5.5.5"])
                executors.execute_ping_probe("example.com", {"count": 2, "timeout": 1})
                self.assertEqual(run.call_args.args[0][-1], "example.com")
                self.assertNotIn("-I", run.call_args.args[0])
