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
