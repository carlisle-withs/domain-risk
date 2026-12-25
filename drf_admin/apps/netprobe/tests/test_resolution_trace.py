from unittest import mock

from django.test import SimpleTestCase

from netprobe.services.executors import (
    _build_delegation_chain,
    _delegation_candidate_zones,
    collect_root_service_probe,
    ipv6_route_available,
    trace_resolution_path,
)

NOERROR_FLAGS = {"aa": False, "ra": False, "ad": False, "cd": False, "rd": False, "edns": True}
AUTH_FLAGS = dict(NOERROR_FLAGS, aa=True)


def _step(rcode, answer=(), authority=(), additional=(), error_kind="", error_message="", flags=None):
    return {
        "rcode": rcode,
        "latency_ms": 1.0 if rcode == "NOERROR" else None,
        "answer": list(answer),
        "authority": list(authority),
        "additional": list(additional),
        "resolved_ips": [],
        "cname_chain": [],
        "error_kind": error_kind,
        "error_message": error_message,
        "flags": dict(NOERROR_FLAGS if flags is None else flags),
        "raw_output": "",
        "success": rcode == "NOERROR",
        "server_mode": "resolver",
    }


def _timeout():
    return _step("TIMEOUT", error_kind="timeout", error_message="The DNS operation timed out.", flags={})


ROOT_TIMEOUT_IP = "198.41.0.4"
ROOT_OK_IP = "199.9.14.201"
TLD_IP = "192.5.6.30"
AUTH_IP = "192.0.2.53"
IPV6_ROOT = "2001:503:ba3e::2:30"
ROOT_REFERRAL = _step(
    "NOERROR",
    authority=["com. 172800 IN NS a.gtld-servers.net."],
    additional=["a.gtld-servers.net. 172800 IN A %s" % TLD_IP],
)
TLD_REFERRAL = _step(
    "NOERROR",
    authority=["example.com. 172800 IN NS ns1.example.com.", "example.com. 172800 IN NS ns2.example.com."],
    additional=["ns1.example.com. 172800 IN A %s" % AUTH_IP, "ns2.example.com. 172800 IN A 192.0.2.54"],
)


def _trace(responses, roots, query_name="www.example.com", ipv6_available=None):
    def fake_query(**kwargs):
        return responses[kwargs["resolver_ip"]]

    with mock.patch("netprobe.services.executors.run_single_dns_query", side_effect=fake_query):
        if ipv6_available is None:
            return trace_resolution_path(query_name, root_servers=roots)
        with mock.patch("netprobe.services.executors.ipv6_route_available", return_value=ipv6_available):
            return trace_resolution_path(query_name, root_servers=roots)


class TraceResolutionPathTestCase(SimpleTestCase):
    def test_timeout_recovered_by_next_server_is_not_an_error(self):
        trace = _trace(
            {
                ROOT_TIMEOUT_IP: _timeout(),
                ROOT_OK_IP: ROOT_REFERRAL,
                TLD_IP: TLD_REFERRAL,
                AUTH_IP: _step("NOERROR", answer=["www.example.com. 300 IN A 192.0.2.80"], authority=["example.com. 300 IN NS ns1.example.com."], flags=AUTH_FLAGS),
            },
            roots=[ROOT_TIMEOUT_IP, ROOT_OK_IP],
        )

        self.assertEqual(trace["status"], "complete")
        self.assertEqual(trace["errors"], [])
        self.assertEqual(trace["terminalIps"], [AUTH_IP])
        # 超时的那次尝试仍保留在 hops 里供复核查看
        self.assertEqual([hop["rcode"] for hop in trace["hops"]], ["TIMEOUT", "NOERROR", "NOERROR", "NOERROR"])

    def test_whole_hop_failure_still_records_errors(self):
        trace = _trace({ROOT_TIMEOUT_IP: _timeout(), ROOT_OK_IP: _timeout()}, roots=[ROOT_TIMEOUT_IP, ROOT_OK_IP])

        self.assertEqual(trace["status"], "failed")
        self.assertEqual([error["type"] for error in trace["errors"]], ["timeout", "timeout"])
        self.assertEqual([error["role"] for error in trace["errors"]], ["root", "root"])

    def test_terminal_ns_prefers_authority_ns_over_referral(self):
        trace = _trace(
            {
                ROOT_OK_IP: ROOT_REFERRAL,
                TLD_IP: TLD_REFERRAL,
                AUTH_IP: _step(
                    "NOERROR",
                    answer=["www.example.com. 300 IN A 192.0.2.80"],
                    authority=["example.com. 300 IN NS dns.example.com.", "example.com. 300 IN NS ns2.example.com."],
                    flags=AUTH_FLAGS,
                ),
            },
            roots=[ROOT_OK_IP],
        )

        self.assertEqual(trace["status"], "complete")
        self.assertEqual(trace["terminalNs"], ["dns.example.com", "ns2.example.com"])

    def test_terminal_ns_falls_back_to_referral_when_authority_omits_ns(self):
        trace = _trace(
            {
                ROOT_OK_IP: ROOT_REFERRAL,
                TLD_IP: TLD_REFERRAL,
                AUTH_IP: _step("NOERROR", answer=["www.example.com. 300 IN A 192.0.2.80"], flags=AUTH_FLAGS),
            },
            roots=[ROOT_OK_IP],
        )

        self.assertEqual(trace["status"], "complete")
        self.assertEqual(trace["terminalNs"], ["ns1.example.com", "ns2.example.com"])

    def test_delegation_candidate_zones_lists_suffixes_below_registrable_domain(self):
        self.assertEqual(
            _delegation_candidate_zones("www.pn.pinning.dns4test.com", "dns4test.com"),
            [
                "www.pn.pinning.dns4test.com",
                "pn.pinning.dns4test.com",
                "pinning.dns4test.com",
            ],
        )
        self.assertEqual(_delegation_candidate_zones("www.example.com", "example.com"), ["www.example.com"])
        self.assertEqual(_delegation_candidate_zones("example.com", "example.com"), [])

    def test_tcp_timeout_falls_back_to_udp_per_server(self):
        def fake_query(**kwargs):
            if kwargs["resolver_ip"] == AUTH_IP and kwargs["transport"] == "tcp":
                return _timeout()
            return {
                ROOT_OK_IP: ROOT_REFERRAL,
                TLD_IP: TLD_REFERRAL,
                AUTH_IP: _step(
                    "NOERROR",
                    answer=["www.example.com. 300 IN A 192.0.2.80"],
                    authority=["example.com. 300 IN NS ns1.example.com."],
                    flags=AUTH_FLAGS,
                ),
            }[kwargs["resolver_ip"]]

        with mock.patch("netprobe.services.executors.run_single_dns_query", side_effect=fake_query):
            with mock.patch("netprobe.services.executors.ipv6_route_available", return_value=False):
                trace = trace_resolution_path("www.example.com", root_servers=[ROOT_OK_IP], transport="tcp")

        self.assertEqual(trace["status"], "complete")
        auth_hops = [hop for hop in trace["hops"] if hop["server"] == AUTH_IP]
        self.assertEqual(len(auth_hops), 1)
        self.assertEqual(auth_hops[0]["transport"], "udp")
        self.assertTrue(auth_hops[0]["transportFallback"])
        self.assertEqual(auth_hops[0]["nsOwner"], "example.com")

    def test_build_delegation_chain_extracts_intermediate_zones(self):
        trace = {
            "hops": [
                {"role": "tld", "server": "192.5.6.30", "rcode": "NOERROR", "errorKind": "", "nsOwner": "dns4test.com", "ns": ["dns9.hichina.com", "dns10.hichina.com"], "glueMap": {"dns9.hichina.com": ["120.76.107.42"]}},
                {"role": "auth", "server": "120.76.107.42", "rcode": "NOERROR", "errorKind": "", "nsOwner": "pinning.dns4test.com", "ns": ["pinningns.dns4test.com"], "glueMap": {"pinningns.dns4test.com": ["150.109.108.87"]}},
                {"role": "auth", "server": "150.109.108.87", "rcode": "NOERROR", "errorKind": "", "nsOwner": "pn.pinning.dns4test.com", "ns": ["ns1.pn.pinning.dns4test.com"], "glueMap": {"ns1.pn.pinning.dns4test.com": ["43.159.197.154"]}},
            ]
        }
        chain = _build_delegation_chain(trace, zone_domain="dns4test.com")
        by_zone = {item["zone"]: item for item in chain}
        self.assertEqual(sorted(by_zone.keys()), ["dns4test.com", "pinning.dns4test.com", "pn.pinning.dns4test.com"])
        self.assertEqual(by_zone["pn.pinning.dns4test.com"]["nsNames"], ["ns1.pn.pinning.dns4test.com"])
        self.assertEqual(by_zone["pn.pinning.dns4test.com"]["glueMap"], {"ns1.pn.pinning.dns4test.com": ["43.159.197.154"]})

    def test_ipv6_servers_skipped_when_no_ipv6_route(self):
        queried = []

        def fake_query(**kwargs):
            queried.append(kwargs["resolver_ip"])
            responses = {
                IPV6_ROOT: _timeout(),
                ROOT_OK_IP: ROOT_REFERRAL,
                TLD_IP: TLD_REFERRAL,
                AUTH_IP: _step("NOERROR", answer=["www.example.com. 300 IN A 192.0.2.80"], flags=AUTH_FLAGS),
            }
            return responses[kwargs["resolver_ip"]]

        with mock.patch("netprobe.services.executors.run_single_dns_query", side_effect=fake_query):
            with mock.patch("netprobe.services.executors.ipv6_route_available", return_value=False):
                trace = trace_resolution_path("www.example.com", root_servers=[IPV6_ROOT, ROOT_OK_IP])

        self.assertEqual(trace["status"], "complete")
        # 没有 IPv6 出口时，不把同一跳的尝试次数花在必然超时的 IPv6 服务器上
        self.assertEqual(queried, [ROOT_OK_IP, TLD_IP, AUTH_IP])
        self.assertEqual([hop["server"] for hop in trace["hops"]], [ROOT_OK_IP, TLD_IP, AUTH_IP])

    def test_ipv6_servers_are_used_when_ipv6_route_available(self):
        trace = _trace(
            {IPV6_ROOT: ROOT_REFERRAL, ROOT_OK_IP: ROOT_REFERRAL, TLD_IP: TLD_REFERRAL, AUTH_IP: _step("NOERROR", answer=["www.example.com. 300 IN A 192.0.2.80"], flags=AUTH_FLAGS)},
            roots=[IPV6_ROOT, ROOT_OK_IP],
            ipv6_available=True,
        )

        self.assertEqual(trace["status"], "complete")
        self.assertEqual([hop["server"] for hop in trace["hops"]], [IPV6_ROOT, TLD_IP, AUTH_IP])

    def test_all_ipv6_hop_is_still_attempted_without_ipv6_route(self):
        # 整跳只有 IPv6 服务器时没法跳过，失败要照常暴露
        trace = _trace({IPV6_ROOT: _timeout()}, roots=[IPV6_ROOT], ipv6_available=False)

        self.assertEqual(trace["status"], "failed")
        self.assertEqual([hop["server"] for hop in trace["hops"]], [IPV6_ROOT])
        self.assertEqual([error["type"] for error in trace["errors"]], ["timeout"])

    def test_ipv6_route_available_caches_result(self):
        fake_socket = mock.Mock()
        fake_socket.connect_ex.return_value = 101
        with mock.patch("netprobe.services.executors.socket.socket", return_value=fake_socket) as socket_factory:
            with mock.patch("netprobe.services.executors._IPV6_ROUTE_CACHE", {"checked_at": None, "available": False}):
                self.assertFalse(ipv6_route_available())
                fake_socket.connect_ex.return_value = 0
                # 结果按进程缓存，有效期内不再建 socket
                self.assertFalse(ipv6_route_available())

        socket_factory.assert_called_once()
        self.assertTrue(fake_socket.close.called)

class RootServiceProbeTestCase(SimpleTestCase):
    def test_multi_root_timeout_is_evaluable_root_failure(self):
        with mock.patch("netprobe.services.executors.run_single_dns_query", return_value=_timeout()):
            result = collect_root_service_probe("example.com", root_servers=[ROOT_TIMEOUT_IP, ROOT_OK_IP])
        self.assertTrue(result["available"])
        self.assertTrue(result["evaluable"])
        self.assertTrue(result["allFailed"])
        self.assertEqual(result["failureMode"], "timeout")
        self.assertEqual(result["serverCount"], 2)

    def test_one_root_success_means_root_reachable(self):
        def fake_query(**kwargs):
            if kwargs["resolver_ip"] == ROOT_TIMEOUT_IP:
                return _timeout()
            return _step("NOERROR", answer=[". 300 IN NS a.root-servers.net."])

        with mock.patch("netprobe.services.executors.run_single_dns_query", side_effect=fake_query):
            result = collect_root_service_probe("example.com", root_servers=[ROOT_TIMEOUT_IP, ROOT_OK_IP])
        self.assertTrue(result["evaluable"])
        self.assertFalse(result["allFailed"])
        self.assertEqual(result["successCount"], 1)
