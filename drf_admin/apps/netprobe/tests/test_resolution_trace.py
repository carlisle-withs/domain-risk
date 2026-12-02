from unittest import mock

from django.test import SimpleTestCase

from netprobe.services.executors import trace_resolution_path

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


def _trace(responses, roots, query_name="www.example.com"):
    def fake_query(**kwargs):
        return responses[kwargs["resolver_ip"]]

    with mock.patch("netprobe.services.executors.run_single_dns_query", side_effect=fake_query):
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
