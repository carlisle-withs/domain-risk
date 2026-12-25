from django.test import TestCase

from dnsrisk.models import DnsBatchScanJob, DnsTrustDomain, DnsTrustHost
from dnsrisk.services import _build_scan_probe_options, create_scan_job


class ScanAnalysisModeTests(TestCase):
    def setUp(self):
        self.domain = DnsTrustDomain.objects.create(domain="example.com", environment="prod")
        self.host = DnsTrustHost.objects.create(
            domain=self.domain,
            fqdn="example.com",
            baseline_status=DnsTrustHost.STATUS_TRUSTED,
        )

    def _create_job(self, **kwargs):
        return create_scan_job(environment="prod", host_ids=[self.host.id], auto_start=False, **kwargs)

    def test_fast_mode_disables_deep_methods(self):
        job = self._create_job(analysis_mode="fast", route_sample_percent=100)
        self.assertEqual(job.analysis_mode, DnsBatchScanJob.ANALYSIS_MODE_FAST)
        self.assertEqual(job.route_sample_percent, 0)

        options = _build_scan_probe_options(job, self.host)
        self.assertFalse(options["trace_resolution_path"])
        self.assertFalse(options["authority_method_analysis"])
        self.assertFalse(options["route_path_analysis"])
        self.assertEqual(options["latency_sample_count"], 1)

    def test_deep_mode_enables_deep_methods(self):
        job = self._create_job(analysis_mode="deep")
        self.assertEqual(job.analysis_mode, DnsBatchScanJob.ANALYSIS_MODE_DEEP)
        self.assertEqual(job.route_sample_percent, 100)

        options = _build_scan_probe_options(job, self.host)
        self.assertTrue(options["route_path_analysis"])
        self.assertNotIn("trace_resolution_path", options)
        self.assertNotIn("authority_method_analysis", options)

    def test_deep_mode_route_sampling_can_disable_route_path(self):
        job = self._create_job(analysis_mode="deep", route_sample_percent=0)
        options = _build_scan_probe_options(job, self.host)
        self.assertFalse(options["route_path_analysis"])

    def test_invalid_analysis_mode_rejected(self):
        with self.assertRaises(ValueError):
            self._create_job(analysis_mode="turbo")


class ProbeDispatchBackendTests(TestCase):
    def test_django_db_result_backend_falls_back_to_broker_for_probe_dispatch(self):
        import os
        from unittest import mock

        from dnsrisk.services import _probe_dispatch_backend_urls

        env = {
            "PROBE_AGENT_CELERY_BROKER_URL": "redis://redis:6379/5",
            "CELERY_BROKER_URL": "redis://redis:6379/5",
            "CELERY_RESULT_BACKEND": "django-db",
        }
        with mock.patch.dict(os.environ, env, clear=False):
            os.environ.pop("PROBE_AGENT_CELERY_RESULT_BACKEND", None)
            broker_url, result_backend = _probe_dispatch_backend_urls()
        self.assertEqual(broker_url, "redis://redis:6379/5")
        self.assertEqual(result_backend, "redis://redis:6379/5")


class ProbeDispatchAppBackendTests(TestCase):
    def test_dispatch_app_uses_redis_even_when_env_result_backend_is_django_db(self):
        import os
        from unittest import mock

        from dnsrisk import services

        old_app = services._PROBE_DISPATCH_APP
        env = {
            "PROBE_AGENT_CELERY_BROKER_URL": "redis://redis:6379/5",
            "CELERY_BROKER_URL": "redis://redis:6379/5",
            "CELERY_RESULT_BACKEND": "django-db",
        }
        try:
            services._PROBE_DISPATCH_APP = None
            with mock.patch.dict(os.environ, env, clear=False):
                os.environ.pop("PROBE_AGENT_CELERY_RESULT_BACKEND", None)
                app = services.get_probe_dispatch_app()
                self.assertNotIn("DatabaseBackend", app.backend.__class__.__name__)
        finally:
            services._PROBE_DISPATCH_APP = old_app


class FakeIpGuardTests(TestCase):
    def setUp(self):
        self.domain = DnsTrustDomain.objects.create(domain="fake-guard.example", environment="prod")
        self.host = DnsTrustHost.objects.create(
            domain=self.domain,
            fqdn="fake-guard.example",
            baseline_status=DnsTrustHost.STATUS_TRUSTED,
        )

    def test_is_fake_probe_ip(self):
        from dnsrisk.services import is_fake_probe_ip

        self.assertTrue(is_fake_probe_ip("198.18.0.83"))
        self.assertTrue(is_fake_probe_ip("198.19.1.2"))
        self.assertTrue(is_fake_probe_ip("2001:2::10"))
        self.assertFalse(is_fake_probe_ip("113.108.81.189"))
        self.assertFalse(is_fake_probe_ip("2400:3200::1"))
        self.assertFalse(is_fake_probe_ip("not-an-ip"))

    def test_fake_ip_observation_skips_snapshot_judgement(self):
        from dnsrisk.models import DnsObservationSnapshot, DnsRiskVerdictLatest
        from dnsrisk.services import record_dns_observation

        host = DnsTrustHost.objects.create(
            domain=self.domain,
            fqdn="www.fake-guard.example",
            baseline_status=DnsTrustHost.STATUS_TRUSTED,
        )
        payload = {
            "fqdn": "www.fake-guard.example",
            "zone_domain": "fake-guard.example",
            "resolver_ip": "223.5.5.5",
            "compare_with_trust": True,
            "status": "success",
            "rcode": "NOERROR",
            "unique_ip_set": ["198.18.0.10"],
            "records": [
                {
                    "section": "answer",
                    "rrname": "www.fake-guard.example",
                    "rrtype": "A",
                    "rrvalue": "198.18.0.10",
                    "ttl": 60,
                }
            ],
        }
        snapshot = record_dns_observation(None, payload, host=host)
        self.assertEqual(snapshot.status, DnsObservationSnapshot.STATUS_FAILED)
        self.assertEqual(snapshot.error_kind, "environment_fake_ip")
        self.assertFalse(DnsRiskVerdictLatest.objects.filter(host=host, snapshot=snapshot).exists())

    def test_review_rejects_fake_ip_candidate(self):
        from dnsrisk.models import DnsTrustCandidateBatch, DnsTrustCandidateRecord
        from dnsrisk.services import review_host_candidates

        batch = DnsTrustCandidateBatch.objects.create(environment="prod", source_label="test")
        DnsTrustCandidateRecord.objects.create(
            batch=batch,
            host=self.host,
            section="answer",
            rrname=self.host.fqdn,
            rrtype="A",
            rrvalue="198.18.0.9",
            ttl_min=60,
            ttl_max=60,
            is_required=True,
        )
        with self.assertRaises(ValueError):
            review_host_candidates(self.host.id, batch.id, approve=True)
        self.assertEqual(self.host.baseline_records.count(), 0)


class ResolverConsensusNoiseTests(TestCase):
    def setUp(self):
        self.domain = DnsTrustDomain.objects.create(domain="resolver-test.example", environment="prod")
        self.host = DnsTrustHost.objects.create(domain=self.domain, fqdn="www.resolver-test.example")

    def test_timeout_resolver_is_not_material_divergence(self):
        from unittest import mock
        from dnsrisk.risk_rules import probe_resolver_consensus

        def fake_query(**kwargs):
            resolver = kwargs["resolver_ip"]
            self.assertEqual(kwargs["transport"], "tcp")
            if resolver == "3.3.3.3":
                return {"rcode": "TIMEOUT", "answer": [], "error_kind": "timeout", "error_message": "timed out"}
            return {
                "rcode": "NOERROR",
                "answer": ["www.resolver-test.example. 60 IN A 1.2.3.4"],
                "error_kind": "",
                "error_message": "",
            }

        with mock.patch("netprobe.services.executors.run_single_dns_query", side_effect=fake_query), mock.patch(
            "dnsrisk.risk_rules.settings"
        ) as settings_mock:
            settings_mock.DNSRISK_RESOLVER_TRANSPORT = "tcp"
            settings_mock.DNSRISK_DEFAULT_RESOLVER_POOL = ["1.1.1.1", "2.2.2.2", "3.3.3.3"]
            consensus = probe_resolver_consensus(self.host, ["1.1.1.1", "2.2.2.2", "3.3.3.3"], 2)

        self.assertEqual(consensus["divergence"], False)
        self.assertEqual(consensus["divergentKeys"], [])
        self.assertTrue(consensus["errors"])
        self.assertEqual(consensus["errors"][0]["resolver"], "3.3.3.3")

    def test_default_resolver_pool_is_configurable(self):
        from unittest import mock
        from dnsrisk.risk_rules import normalize_resolver_pool

        with mock.patch("dnsrisk.risk_rules.settings") as settings_mock:
            settings_mock.DNSRISK_DEFAULT_RESOLVER_POOL = ["223.5.5.5", "8.8.8.8"]
            self.assertEqual(normalize_resolver_pool("223.5.5.5"), ["223.5.5.5", "8.8.8.8"])


class ResolverConsensusMalformedNsTests(TestCase):
    def test_cname_only_ns_answer_is_not_divergence(self):
        from unittest import mock
        from dnsrisk.risk_rules import probe_resolver_consensus

        domain = DnsTrustDomain.objects.create(domain="ns-malformed.example", environment="prod")
        host = DnsTrustHost.objects.create(domain=domain, fqdn="ns-malformed.example")

        def fake_query(**kwargs):
            if kwargs["resolver_ip"] == "8.8.8.8" and kwargs["record_type"] == "NS":
                return {
                    "rcode": "NOERROR",
                    "answer": ["ns-malformed.example. 60 IN CNAME target.example."],
                    "error_kind": "",
                    "error_message": "",
                }
            if kwargs["record_type"] == "NS":
                return {
                    "rcode": "NOERROR",
                    "answer": ["ns-malformed.example. 60 IN NS ns1.example."],
                    "error_kind": "",
                    "error_message": "",
                }
            return {
                "rcode": "NOERROR",
                "answer": ["ns-malformed.example. 60 IN CNAME target.example."],
                "error_kind": "",
                "error_message": "",
            }

        with mock.patch("netprobe.services.executors.run_single_dns_query", side_effect=fake_query), mock.patch(
            "dnsrisk.risk_rules.settings"
        ) as settings_mock:
            settings_mock.DNSRISK_RESOLVER_TRANSPORT = "tcp"
            settings_mock.DNSRISK_DEFAULT_RESOLVER_POOL = ["223.5.5.5", "8.8.8.8"]
            consensus = probe_resolver_consensus(host, ["223.5.5.5", "8.8.8.8"], 2)

        self.assertFalse(consensus["divergence"])
        self.assertEqual(consensus["divergentKeys"], [])


class NetworkTimeoutPathTests(TestCase):
    def test_auth_timeout_without_terminal_ips_is_not_path_anomaly(self):
        from dnsrisk.risk_rules import _build_resolution_path_evidence

        class Snap:
            flags = {
                "resolutionTrace": {
                    "status": "failed",
                    "terminalNs": ["ns1.example."],
                    "terminalIps": [],
                    "errors": [{"hop": 3, "role": "auth", "type": "timeout"}],
                    "hops": [],
                }
            }

        hit, evidence, _summary = _build_resolution_path_evidence(Snap(), "example.com", ["ns1.example"], [])
        self.assertFalse(hit)
        self.assertTrue(evidence.get("traceInsufficient"))

    def test_complete_terminal_ip_mismatch_is_still_path_anomaly(self):
        from dnsrisk.risk_rules import _build_resolution_path_evidence

        class Snap:
            flags = {
                "resolutionTrace": {
                    "status": "complete",
                    "terminalNs": ["ns1.example."],
                    "terminalIps": ["2.2.2.2"],
                    "errors": [],
                    "hops": [],
                }
            }

        hit, evidence, _summary = _build_resolution_path_evidence(Snap(), "example.com", ["ns1.example"], ["1.1.1.1"])
        self.assertTrue(hit)
        self.assertIn("terminal_ip_mismatch", evidence["traceMismatchReasons"])


class FalsePositiveReductionTests(TestCase):
    def _trace_snap(self, trace):
        class Snap:
            flags = {"resolutionTrace": trace}

        return Snap()

    def test_stalled_auth_trace_with_ns_mismatch_is_insufficient(self):
        from dnsrisk.risk_rules import _build_resolution_path_evidence

        trace = {
            "status": "failed",
            "terminalNs": ["ns1.youth.cn", "ns2.youth.cn"],
            "terminalIps": [],
            "errors": [{"hop": 3, "role": "auth", "type": "timeout"}],
            "hops": [
                {"index": 2, "role": "tld", "server": "203.119.25.1", "rcode": "NOERROR", "ns": ["ns1.youth.cn", "ns2.youth.cn"], "glueIps": []},
                {"index": 3, "role": "auth", "server": "180.163.117.119", "rcode": "TIMEOUT", "errorKind": "timeout"},
            ],
        }
        hit, evidence, _ = _build_resolution_path_evidence(
            self._trace_snap(trace), "youth.cn", ["ns1.k618.cn", "ns2.k618.cn"], ["180.163.117.119"]
        )
        self.assertFalse(hit)
        self.assertTrue(evidence.get("traceInsufficient"))

    def test_dnspod_alias_ns_and_delegation_ip_is_not_mismatch(self):
        from dnsrisk.risk_rules import _build_resolution_path_evidence

        trace = {
            "status": "complete",
            "terminalNs": ["ns3.dnsv2.com", "ns4.dnsv2.com"],
            "terminalIps": ["163.177.5.55"],
            "errors": [],
            "hops": [
                {"index": 2, "role": "tld", "server": "203.119.25.1", "rcode": "NOERROR", "ns": ["ns3.dnsv2.com", "ns4.dnsv2.com"], "glueIps": []},
                {"index": 3, "role": "auth", "server": "163.177.5.55", "rcode": "NOERROR", "errorKind": "", "flags": {"aa": True}, "ns": [], "answer": ["360doc.cn. 600 IN CNAME x.dnspod.net."]},
            ],
        }
        hit, evidence, _ = _build_resolution_path_evidence(
            self._trace_snap(trace), "360doc.cn", ["cockle.dnspod.net", "tan.dnspod.net"], ["1.12.0.4", "1.14.119.35"]
        )
        self.assertFalse(hit)
        self.assertEqual(evidence["traceMismatchReasons"], [])

    def test_delegation_provider_ip_difference_is_not_mismatch(self):
        from dnsrisk.risk_rules import _build_resolution_path_evidence

        trace = {
            "status": "complete",
            "terminalNs": ["celsius.dnspod.net", "joshua.dnspod.net"],
            "terminalIps": ["125.94.59.155"],
            "errors": [],
            "hops": [
                {"index": 2, "role": "tld", "server": "203.119.25.1", "rcode": "NOERROR", "ns": ["ns3.dnsv2.com", "ns4.dnsv2.com"], "glueIps": []},
                {"index": 3, "role": "auth", "server": "125.94.59.155", "rcode": "NOERROR", "errorKind": "", "flags": {"aa": True}, "ns": ["celsius.dnspod.net", "joshua.dnspod.net"]},
            ],
        }
        hit, evidence, _ = _build_resolution_path_evidence(
            self._trace_snap(trace), "taoguba.com.cn", ["celsius.dnspod.net", "joshua.dnspod.net"], ["1.12.0.4"]
        )
        self.assertFalse(hit)
        self.assertEqual(evidence["traceMismatchReasons"], [])

    def test_terminal_ip_from_observed_parent_glue_is_not_mismatch(self):
        from dnsrisk.risk_rules import _build_resolution_path_evidence

        trace = {
            "status": "complete",
            "terminalNs": ["ns1.dns.com", "ns2.dns.com"],
            "terminalIps": ["154.86.21.128"],
            "errors": [],
            "hops": [
                {"index": 2, "role": "tld", "server": "192.5.6.30", "rcode": "NOERROR", "ns": ["ns1.dns.com", "ns2.dns.com"], "glueIps": ["154.23.191.128", "154.86.21.128"]},
                {"index": 3, "role": "auth", "server": "154.86.21.128", "rcode": "NOERROR", "errorKind": "", "flags": {"aa": True}, "ns": ["ns1.dns.com", "ns2.dns.com"]},
            ],
        }
        hit, evidence, _ = _build_resolution_path_evidence(
            self._trace_snap(trace), "k73.com", ["ns1.dns.com", "ns2.dns.com"], ["177.2.31.128", "200.222.228.128"]
        )
        self.assertFalse(hit)
        self.assertEqual(evidence["traceMismatchReasons"], [])

    def test_same_cdn_provider_cname_difference_is_not_divergence(self):
        from dnsrisk.risk_rules import _is_material_query_divergence

        signatures = [
            {"rcode": "NOERROR", "recordType": "A", "values": ["CNAME:alb-1pg6f0xqgr4sg845wfa949a8d.cn-beijing.volcalb.com"]},
            {"rcode": "NOERROR", "recordType": "A", "values": ["CNAME:alb-bdtn4qrcgc1s8dv40n1h7zsg.cn-beijing.volcalb.com"]},
        ]
        self.assertFalse(_is_material_query_divergence(signatures))

    def test_alidns_ns_alias_difference_is_not_divergence(self):
        from dnsrisk.risk_rules import _is_material_query_divergence

        signatures = [
            {"rcode": "NOERROR", "recordType": "NS", "values": ["NS:ns1.alibabadns.com", "NS:ns2.alibabadns.com"]},
            {"rcode": "NOERROR", "recordType": "NS", "values": ["NS:vip3.alidns.com", "NS:vip4.alidns.com"]},
        ]
        self.assertFalse(_is_material_query_divergence(signatures))

    def test_cross_provider_ns_difference_is_still_divergence(self):
        from dnsrisk.risk_rules import _is_material_query_divergence

        signatures = [
            {"rcode": "NOERROR", "recordType": "NS", "values": ["NS:ns1.alidns.com", "NS:ns2.alidns.com"]},
            {"rcode": "NOERROR", "recordType": "NS", "values": ["NS:ns1.cloudflare.com", "NS:ns2.cloudflare.com"]},
        ]
        self.assertTrue(_is_material_query_divergence(signatures))

    def _create_no_service_snapshot(self, baseline_types, step_outcomes):
        import json

        from dnsrisk.models import (
            DnsObservationSnapshot, DnsRiskVerdictLatest, DnsTrustDomain, DnsTrustHost,
            DnsTrustRecordBaseline,
        )
        from dnsrisk.risk_rules import evaluate_snapshot

        domain = DnsTrustDomain.objects.create(domain="mca.example.cn", environment="prod")
        host = DnsTrustHost.objects.create(domain=domain, fqdn="mca.example.cn", baseline_status=DnsTrustHost.STATUS_TRUSTED)
        values = {
            "NS": ("mca.example.cn", "ns1.mca.example.cn."),
            "SOA": ("mca.example.cn", "localhost. root.localhost. 1 10800 3600 604800 1800"),
            "A": ("mca.example.cn", "1.2.3.4"),
        }
        for rrtype in baseline_types:
            rrname, rrvalue = values[rrtype]
            DnsTrustRecordBaseline.objects.create(
                host=host,
                section=DnsTrustRecordBaseline.SECTION_ANSWER,
                rrname=rrname,
                rrtype=rrtype,
                rrvalue=rrvalue,
            )
        snapshot = DnsObservationSnapshot.objects.create(
            host=host,
            fqdn="mca.example.cn",
            zone_domain="mca.example.cn",
            compare_with_trust=True,
            status=DnsObservationSnapshot.STATUS_FAILED,
            rcode="SERVFAIL",
            error_kind="servfail",
            flags_text=json.dumps({
                "stepOutcomes": step_outcomes,
                "resolutionTrace": {
                    "status": "failed",
                    "hops": [
                        {"index": 1, "role": "root", "server": "198.41.0.4", "rcode": "SERVFAIL", "errorKind": "servfail"},
                        {"index": 1, "role": "root", "server": "199.9.14.201", "rcode": "SERVFAIL", "errorKind": "servfail"},
                    ],
                    "errors": [
                        {"hop": 1, "role": "root", "server": "198.41.0.4", "type": "servfail"},
                        {"hop": 1, "role": "root", "server": "199.9.14.201", "type": "servfail"},
                    ],
                },
            }),
        )
        evaluate_snapshot(snapshot, allowed_risks=["no_service"])
        return DnsRiskVerdictLatest.objects.get(host=host, risk_type="no_service")

    def test_transient_a_servfail_when_baseline_has_no_a_is_not_no_service(self):
        verdict = self._create_no_service_snapshot(
            ["NS", "SOA"],
            [
                {"record_type": "A", "success": False, "error_kind": "servfail"},
                {"record_type": "NS", "success": True, "error_kind": ""},
                {"record_type": "SOA", "success": True, "error_kind": ""},
            ],
        )
        self.assertEqual(verdict.status, "normal")

    def test_a_servfail_when_baseline_requires_a_is_no_service(self):
        verdict = self._create_no_service_snapshot(
            ["A", "NS"],
            [
                {"record_type": "A", "success": False, "error_kind": "servfail"},
                {"record_type": "NS", "success": True, "error_kind": ""},
            ],
        )
        self.assertEqual(verdict.status, "suspicious")

    def test_resolver_ns_subsets_of_delegation_are_not_divergence(self):
        from dnsrisk.risk_rules import _find_material_resolver_divergence_keys

        signatures = {
            "223.5.5.5": {
                "china.cn/NS": {
                    "rcode": "NOERROR",
                    "recordType": "NS",
                    "values": ["NS:ns1.china-online.com.cn", "NS:ns1.china.org.cn"],
                }
            },
            "8.8.8.8": {
                "china.cn/NS": {
                    "rcode": "NOERROR",
                    "recordType": "NS",
                    "values": [
                        "NS:cl1.sfndns.cn", "NS:cl1.sfndns.com", "NS:cl2.sfndns.cn",
                        "NS:cl2.sfndns.com", "NS:vip1.sfndns.cn", "NS:vip2.sfndns.cn",
                    ],
                }
            },
        }
        delegation_ns = [
            "cl1.sfndns.cn", "cl1.sfndns.com", "cl2.sfndns.cn", "cl2.sfndns.com",
            "ns1.china.org.cn", "ns1.china-online.com.cn",
        ]
        self.assertEqual(_find_material_resolver_divergence_keys(signatures, delegation_ns=delegation_ns), [])

    def test_resolver_ns_outside_delegation_is_still_divergence(self):
        from dnsrisk.risk_rules import _find_material_resolver_divergence_keys

        signatures = {
            "223.5.5.5": {"china.cn/NS": {"rcode": "NOERROR", "recordType": "NS", "values": ["NS:ns1.china.org.cn"]}},
            "8.8.8.8": {"china.cn/NS": {"rcode": "NOERROR", "recordType": "NS", "values": ["NS:ns1.evil.example"]}},
        }
        delegation_ns = ["ns1.china.org.cn"]
        self.assertEqual(
            _find_material_resolver_divergence_keys(signatures, delegation_ns=delegation_ns),
            ["china.cn/NS"],
        )


class EgressVersionAndDelegationTests(TestCase):
    def test_old_egress_baseline_is_ignored_for_resolution_path(self):
        from django.test import override_settings
        from dnsrisk.models import (
            DnsObservationSnapshot, DnsRiskVerdictLatest, DnsTrustDomain, DnsTrustHost,
            DnsTrustRecordBaseline,
        )
        from dnsrisk.risk_rules import evaluate_snapshot

        domain = DnsTrustDomain.objects.create(domain="old-baseline.example.com", environment="prod")
        host = DnsTrustHost.objects.create(
            domain=domain,
            fqdn="old-baseline.example.com",
            baseline_status=DnsTrustHost.STATUS_TRUSTED,
            baseline_egress_version="",
        )
        DnsTrustRecordBaseline.objects.create(
            host=host,
            section="answer",
            rrname="old-baseline.example.com",
            rrtype="NS",
            rrvalue="ns1.old.example.",
        )
        snapshot = DnsObservationSnapshot.objects.create(
            host=host,
            fqdn="old-baseline.example.com",
            zone_domain="old-baseline.example.com",
            compare_with_trust=True,
            status="success",
            rcode="NOERROR",
            flags_text=__import__("json").dumps({
                "resolutionTrace": {
                    "status": "complete",
                    "terminalNs": ["ns9.evil.example"],
                    "terminalIps": ["9.9.9.9"],
                    "errors": [],
                    "hops": [],
                    "rawSummary": "status=complete",
                }
            }),
        )
        with override_settings(DNSRISK_EGRESS_VERSION="wg-v2"):
            evaluate_snapshot(snapshot, allowed_risks=["resolution_path_anomaly"])
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="resolution_path_anomaly")
        self.assertNotEqual(verdict.status, DnsRiskVerdictLatest.STATUS_INSUFFICIENT_BASELINE)
        self.assertTrue(verdict.evidence.get("baselineEgressStale"))
        self.assertEqual(verdict.evidence["traceMismatchReasons"], [])

    def test_delegation_baseline_accepts_known_delegation_ip_and_rejects_unknown_ip(self):
        from dnsrisk.risk_rules import _build_resolution_path_evidence

        class Snap:
            flags = {
                "resolutionTrace": {
                    "status": "complete",
                    "terminalNs": ["ns3.dnsv2.com", "ns4.dnsv2.com"],
                    "terminalIps": ["163.177.5.55"],
                    "errors": [],
                    "hops": [
                        {"index": 2, "role": "tld", "server": "203.119.25.1", "rcode": "NOERROR", "ns": ["ns3.dnsv2.com", "ns4.dnsv2.com"], "glueIps": []},
                        {"index": 3, "role": "auth", "server": "163.177.5.55", "rcode": "NOERROR", "errorKind": "", "flags": {"aa": True}, "ns": []},
                    ],
                }
            }

        kwargs = dict(
            delegation_ns_names=["ns3.dnsv2.com", "ns4.dnsv2.com"],
            delegation_ns_glue=["163.177.5.55"],
            strict_external_delegation=True,
        )
        hit, evidence, _ = _build_resolution_path_evidence(
            Snap(), "360doc.cn", ["cockle.dnspod.net", "tan.dnspod.net"], ["1.12.0.4"], **kwargs
        )
        self.assertFalse(hit)
        self.assertEqual(evidence["traceMismatchReasons"], [])

        Snap.flags["resolutionTrace"]["terminalIps"] = ["9.9.9.9"]
        hit, evidence, _ = _build_resolution_path_evidence(
            Snap(), "360doc.cn", ["cockle.dnspod.net", "tan.dnspod.net"], ["1.12.0.4"], **kwargs
        )
        self.assertTrue(hit)
        self.assertIn("terminal_ip_mismatch", evidence["traceMismatchReasons"])

    def test_review_candidates_writes_egress_version_and_delegation_baseline(self):
        from dnsrisk.models import (
            DnsTrustCandidateBatch, DnsTrustCandidateRecord, DnsTrustDelegationBaseline,
            DnsTrustDomain, DnsTrustHost, DnsTrustRecordBaseline,
        )
        from dnsrisk.services import review_host_candidates

        domain = DnsTrustDomain.objects.create(domain="delegation.example.com", environment="prod")
        host = DnsTrustHost.objects.create(
            domain=domain,
            fqdn="delegation.example.com",
            baseline_status=DnsTrustHost.STATUS_DRAFT,
        )
        batch = DnsTrustCandidateBatch.objects.create(
            source_type=DnsTrustCandidateBatch.SOURCE_DISCOVERY,
            environment="prod",
            status=DnsTrustCandidateBatch.STATUS_DRAFT,
            egress_version="wg-v2",
            meta_text=__import__("json").dumps({
                "delegationBaselines": {
                    str(host.id): {
                        "nsNames": ["ns3.dnsv2.com"],
                        "glueIps": ["163.177.5.55"],
                    }
                }
            }),
        )
        DnsTrustCandidateRecord.objects.create(
            batch=batch,
            host=host,
            status=DnsTrustCandidateRecord.STATUS_DRAFT,
            section="answer",
            rrname="delegation.example.com",
            rrtype="A",
            rrvalue="1.2.3.4",
        )
        review_host_candidates(host.id, batch.id, approve=True, review_note="initial approval")
        host.refresh_from_db()
        self.assertEqual(host.baseline_egress_version, "wg-v2")
        self.assertEqual(host.baseline_batch_id, batch.id)
        self.assertEqual(host.baseline_note, "initial approval")
        self.assertIsNotNone(host.baseline_approved_at)
        self.assertTrue(DnsTrustRecordBaseline.objects.filter(host=host, egress_version="wg-v2").exists())
        delegation = DnsTrustDelegationBaseline.objects.get(host=host)
        self.assertEqual(delegation.ns_names, ["ns3.dnsv2.com"])
        self.assertEqual(delegation.glue_ips, ["163.177.5.55"])
        self.assertEqual(delegation.egress_version, "wg-v2")

    def test_historical_method_evidence_is_filtered_by_egress_version(self):
        from django.test import override_settings
        from dnsrisk.models import (
            DnsBatchScanJob, DnsBatchScanResult, DnsObservationMethodEvidence,
            DnsObservationSnapshot, DnsTrustDomain, DnsTrustHost,
        )
        from dnsrisk.risk_rules import _historical_method_evidence

        domain = DnsTrustDomain.objects.create(domain="history.example.com", environment="prod")
        host = DnsTrustHost.objects.create(domain=domain, fqdn="history.example.com", baseline_status=DnsTrustHost.STATUS_TRUSTED)
        job = DnsBatchScanJob.objects.create(environment="prod", status="completed")
        old_snapshot = DnsObservationSnapshot.objects.create(
            host=host, fqdn="history.example.com", egress_version="old-v1", flags_text="{}"
        )
        new_snapshot = DnsObservationSnapshot.objects.create(
            host=host, fqdn="history.example.com", egress_version="new-v2", flags_text="{}"
        )
        DnsBatchScanResult.objects.create(job=job, host=host, snapshot=old_snapshot, status="normal")
        DnsObservationMethodEvidence.objects.create(
            snapshot=old_snapshot,
            host=host,
            method_code="latency_distribution_analysis",
            target_ip="1.1.1.1",
            status="success",
            egress_version="old-v1",
            metrics_text='{"avgMs": 10, "p95Ms": 20}',
            evidence_text="{}",
        )
        with override_settings(DNSRISK_EGRESS_VERSION="new-v2"):
            rows = _historical_method_evidence(new_snapshot, "latency_distribution_analysis", "1.1.1.1")
        self.assertEqual(rows, [])

    def test_insufficient_baseline_result_can_seed_method_history(self):
        from django.test import override_settings
        from dnsrisk.models import (
            DnsBatchScanJob, DnsBatchScanResult, DnsObservationMethodEvidence,
            DnsObservationSnapshot, DnsTrustDomain, DnsTrustHost,
        )
        from dnsrisk.risk_rules import _historical_method_evidence

        domain = DnsTrustDomain.objects.create(domain="history2.example.com", environment="prod")
        host = DnsTrustHost.objects.create(domain=domain, fqdn="history2.example.com", baseline_status=DnsTrustHost.STATUS_TRUSTED)
        job = DnsBatchScanJob.objects.create(environment="prod", status="completed")
        historical_snapshot = DnsObservationSnapshot.objects.create(
            host=host, fqdn="history2.example.com", egress_version="v3", flags_text="{}"
        )
        current_snapshot = DnsObservationSnapshot.objects.create(
            host=host, fqdn="history2.example.com", egress_version="v3", flags_text="{}"
        )
        DnsBatchScanResult.objects.create(
            job=job,
            host=host,
            snapshot=historical_snapshot,
            status=DnsBatchScanResult.STATUS_INSUFFICIENT_BASELINE,
        )
        DnsObservationMethodEvidence.objects.create(
            snapshot=historical_snapshot,
            host=host,
            method_code="latency_distribution_analysis",
            target_ip="1.1.1.1",
            status="success",
            egress_version="v3",
            metrics_text='{"avgMs": 10, "p95Ms": 20}',
            evidence_text="{}",
        )
        with override_settings(DNSRISK_EGRESS_VERSION="v3"):
            rows = _historical_method_evidence(current_snapshot, "latency_distribution_analysis", "1.1.1.1")
        self.assertEqual(len(rows), 1)

    def test_authoritative_ns_resolution_failure_does_not_abort_probe_step(self):
        from unittest import mock
        from netprobe.services.executors import run_single_dns_query

        with mock.patch("netprobe.services.executors.resolve_authoritative_server", side_effect=RuntimeError("NS NoAnswer")):
            result = run_single_dns_query(
                query_name="onlinedown.net",
                record_type="AXFR",
                resolver_ip="223.5.5.5",
                timeout=1,
                transport="tcp",
                server_mode="authoritative",
            )
        self.assertFalse(result["success"])
        self.assertEqual(result["rcode"], "AXFRERROR")
        self.assertIn("NS NoAnswer", result["error_message"])


class FailureConfirmationExecutorTests(TestCase):
    def test_timeout_is_confirmed_by_alternate_resolver_and_same_resolver_retry(self):
        from unittest import mock
        from netprobe.services.executors import execute_dns_probe

        def fake_query(**kwargs):
            server = kwargs["resolver_ip"]
            if server == "223.5.5.5":
                return {"rcode": "TIMEOUT", "answer": [], "authority": [], "additional": [], "latency_ms": None, "error_kind": "timeout", "error_message": "timeout", "flags": {}, "raw_output": "timeout", "success": False, "server_mode": "resolver", "resolved_ips": [], "cname_chain": []}
            return {"rcode": "NOERROR", "answer": ["qq.com. 60 IN A 1.2.3.4"], "authority": [], "additional": [], "latency_ms": 20, "error_kind": "", "error_message": "", "flags": {}, "raw_output": "ok", "success": True, "server_mode": "resolver", "resolved_ips": ["1.2.3.4"], "cname_chain": []}

        options = {
            "resolver": "223.5.5.5",
            "record_type": "A",
            "timeout": 1,
            "transport": "tcp",
            "server_mode": "resolver",
            "compare_with_trust": False,
            "trace_resolution_path": False,
            "authority_method_analysis": False,
            "route_path_analysis": False,
            "collect_dnssec_validation": False,
            "confirmation_resolvers": ["8.8.8.8", "223.5.5.5"],
            "query_plan": [{"query_name": "qq.com", "record_type": "A", "transport": "tcp", "server_mode": "resolver"}],
        }
        with mock.patch("netprobe.services.executors.run_single_dns_query", side_effect=fake_query):
            result = execute_dns_probe("qq.com", options)
        obs = result["detail"]["observation_payload"]
        confirmation = obs["flags"]["failureConfirmation"]
        self.assertTrue(confirmation["attempted"])
        self.assertFalse(confirmation["allFailed"])
        self.assertEqual([item["resolver"] for item in confirmation["outcomes"]], ["8.8.8.8", "223.5.5.5"])
