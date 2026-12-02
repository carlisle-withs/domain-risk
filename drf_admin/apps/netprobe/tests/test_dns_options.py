from django.test import SimpleTestCase

from netprobe.services.executors import clean_dns_probe_options


class DnsProbeOptionsTestCase(SimpleTestCase):
    def test_clean_dns_probe_options_builds_compare_plan(self):
        payload = clean_dns_probe_options(
            "www.example.com",
            {
                "resolver": "8.8.8.8",
                "record_type": "A",
                "timeout": 3,
                "transport": "udp",
                "server_mode": "resolver",
                "repeat_count": 2,
                "compare_with_trust": False,
            },
        )
        self.assertEqual(payload["record_type"], "A")
        self.assertTrue(payload["query_plan"])
        self.assertEqual(payload["query_plan"][0]["query_name"], "www.example.com")

    def test_clean_dns_probe_options_forces_axfr_to_tcp(self):
        payload = clean_dns_probe_options(
            "example.com",
            {"record_type": "AXFR", "transport": "udp"},
        )
        self.assertEqual(payload["query_plan"][0]["transport"], "tcp")
