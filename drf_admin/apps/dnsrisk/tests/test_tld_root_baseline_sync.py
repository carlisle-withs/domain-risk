# -*- coding: utf-8 -*-
"""根区 TLD 委派基线全量同步测试。"""
import json
from unittest import mock

from django.core.management import call_command
from django.test import TestCase

from dnsrisk import services as dnsrisk_services
from dnsrisk.models import DnsTrustDomain, DnsTrustTldBaseline


def _fake_root_probe(ns_names, glue_ips=None, servers=("198.41.0.4", "199.9.14.201")):
    return {
        "reason": "",
        "outcomes": [
            {
                "server": server,
                "success": True,
                "rcode": "NOERROR",
                "ns": list(ns_names),
                "glueIps": list(glue_ips or []),
            }
            for server in servers
        ],
    }


class TldRootBaselineSyncTests(TestCase):
    def test_fetch_all_tlds_parses_iana_list(self):
        response = mock.Mock(status_code=200, text="# Version 2026122100\nCOM\nCN\nXN--P1AI\n")

        with mock.patch("requests.get", return_value=response):
            tlds = dnsrisk_services.fetch_all_tlds()

        self.assertEqual(tlds, ["cn", "com", "xn--p1ai"])

    def test_fetch_all_tlds_falls_back_to_root_zone(self):
        failed = mock.Mock(status_code=500, text="")
        root_zone = mock.Mock(
            status_code=200,
            text=(
                ". 86400 IN SOA a.root-servers.net. nstld.verisign-grs.com. 2026122100 1800 900 604800 86400\n"
                "com. 172800 IN NS a.gtld-servers.net.\n"
                "cn. 172800 IN NS a.dns.cn.\n"
            ),
        )

        with mock.patch("requests.get", side_effect=[failed, root_zone]):
            tlds = dnsrisk_services.fetch_all_tlds()

        self.assertEqual(tlds, ["cn", "com"])

    def test_include_all_tlds_syncs_every_iana_tld(self):
        DnsTrustDomain.objects.create(domain="example.com", environment="prod")
        probes = {
            "com": _fake_root_probe(["a.gtld-servers.net", "b.gtld-servers.net"], ["192.5.6.30", "192.5.6.31"]),
            "cn": _fake_root_probe(["a.dns.cn", "b.dns.cn"], ["203.119.25.1"]),
            "org": _fake_root_probe(["a0.org.afilias-nst.info"], ["199.19.56.1"]),
        }

        def fake_collect(tld, **kwargs):
            return probes.get(tld) or {"reason": "insufficient_root_servers", "outcomes": []}

        with mock.patch.object(dnsrisk_services, "fetch_all_tlds", return_value=["com", "cn", "org"]):
            with mock.patch("netprobe.services.executors.collect_tld_root_probe", side_effect=fake_collect):
                result = dnsrisk_services.sync_tld_root_baselines(
                    environment="prod",
                    include_all_tlds=True,
                    max_workers=2,
                )

        self.assertEqual(result["total"], 3)
        self.assertEqual(result["succeeded"], 3)
        self.assertEqual(result["failed"], 0)
        self.assertEqual(DnsTrustTldBaseline.objects.filter(environment="prod").count(), 3)
        cn_baseline = DnsTrustTldBaseline.objects.get(environment="prod", tld="cn")
        self.assertEqual(json.loads(cn_baseline.ns_names_text), ["a.dns.cn", "b.dns.cn"])
        self.assertEqual(json.loads(cn_baseline.glue_ips_text), ["203.119.25.1"])

    def test_sync_requires_two_root_servers_agree_on_ns(self):
        probes = {
            "com": {
                "reason": "",
                "outcomes": [
                    {"server": "198.41.0.4", "success": True, "rcode": "NOERROR", "ns": ["ns1.com"], "glueIps": []},
                    {"server": "199.9.14.201", "success": True, "rcode": "NOERROR", "ns": ["ns2.com"], "glueIps": []},
                ],
            }
        }

        with mock.patch("netprobe.services.executors.collect_tld_root_probe", side_effect=lambda tld, **kwargs: probes[tld]):
            result = dnsrisk_services.sync_tld_root_baselines(
                environment="prod",
                tlds=["com"],
                max_workers=1,
            )

        self.assertEqual(result["results"][0]["ok"], False)
        self.assertEqual(result["results"][0]["successServerCount"], 1)
        self.assertFalse(DnsTrustTldBaseline.objects.filter(environment="prod", tld="com").exists())

    def test_sync_overwrites_existing_baseline_with_consensus_value(self):
        DnsTrustTldBaseline.objects.create(
            environment="prod",
            tld="com",
            ns_names_text=json.dumps(["old.gtld-servers.net"]),
            glue_ips_text=json.dumps(["1.1.1.1"]),
        )
        probe = _fake_root_probe(
            ["a.gtld-servers.net", "b.gtld-servers.net"],
            ["192.5.6.30", "192.5.6.31"],
        )

        with mock.patch("netprobe.services.executors.collect_tld_root_probe", return_value=probe):
            result = dnsrisk_services.sync_tld_root_baselines(
                environment="prod",
                tlds=["com"],
                max_workers=1,
            )

        self.assertEqual(result["succeeded"], 1)
        baseline = DnsTrustTldBaseline.objects.get(environment="prod", tld="com")
        self.assertEqual(json.loads(baseline.ns_names_text), ["a.gtld-servers.net", "b.gtld-servers.net"])
        self.assertEqual(json.loads(baseline.glue_ips_text), ["192.5.6.30", "192.5.6.31"])

    def test_management_command_accepts_scope_all_options(self):
        fake_result = {"environment": "prod", "total": 2, "succeeded": 2, "failed": 0, "results": []}
        with mock.patch(
            "dnsrisk.management.commands.sync_tld_root_baselines.sync_tld_root_baselines",
            return_value=fake_result,
        ) as sync_mock:
            call_command(
                "sync_tld_root_baselines",
                "--environment",
                "prod",
                "--scope",
                "all",
                "--timeout",
                "2",
                "--workers",
                "4",
                "--http-timeout",
                "15",
            )

        kwargs = sync_mock.call_args.kwargs
        self.assertTrue(kwargs["include_all_tlds"])
        self.assertEqual(kwargs["environment"], "prod")
        self.assertEqual(kwargs["timeout"], 2.0)
        self.assertEqual(kwargs["max_workers"], 4)
        self.assertEqual(kwargs["http_timeout"], 15.0)
