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
