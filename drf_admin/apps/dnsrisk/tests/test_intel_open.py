from unittest import mock

from django.test import override_settings
from rest_framework.test import APITestCase

from dnsrisk.intel_open import (
    create_intel_export_job,
    intel_verdict_queryset,
    normalize_intel_filters,
    serialize_filters,
)
from dnsrisk.models import DnsRiskVerdictLatest, DnsTrustDomain, DnsTrustHost

VERDICTS_URL = "/api/netprobe/dns-trust/intel/verdicts"
EXPORT_JOBS_URL = "/api/netprobe/dns-trust/intel/export-jobs"


@override_settings(INTEL_OPEN_API_KEYS=["test-intel-key"], INTEL_OPEN_API_KEY_FILE="")
class IntelVerdictFeedTestCase(APITestCase):
    def setUp(self):
        prod_domain = DnsTrustDomain.objects.create(domain="example.com", environment="prod")
        lab_domain = DnsTrustDomain.objects.create(domain="normal-0001.test", environment="lab")
        self.prod_host = DnsTrustHost.objects.create(domain=prod_domain, fqdn="www.example.com")
        self.lab_host = DnsTrustHost.objects.create(domain=lab_domain, fqdn="www.normal-0001.test")
        DnsRiskVerdictLatest.objects.create(host=self.prod_host, risk_type="record_deletion", status="normal", severity="medium")
        DnsRiskVerdictLatest.objects.create(host=self.lab_host, risk_type="resolution_path_anomaly", status="suspicious", severity="high")

    def _get(self, **params):
        self.client.credentials(HTTP_X_INTEL_KEY="test-intel-key")
        return self.client.get(VERDICTS_URL, params)

    @staticmethod
    def _fqdns(response):
        return sorted(item["fqdn"] for item in response.data["data"]["results"])

    def test_requires_credentials(self):
        response = self.client.get(VERDICTS_URL)

        self.assertEqual(response.status_code, 401)

    def test_default_returns_prod_only(self):
        response = self._get()

        self.assertEqual(response.status_code, 200)
        self.assertEqual(self._fqdns(response), ["www.example.com"])
        self.assertEqual(response.data["data"]["total"], 1)
        self.assertEqual(response.data["data"]["filters"]["environment"], "prod")

    def test_environment_lab_returns_lab_only(self):
        response = self._get(environment="lab")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(self._fqdns(response), ["www.normal-0001.test"])
        self.assertEqual(response.data["data"]["filters"]["environment"], "lab")

    def test_environment_all_returns_both(self):
        response = self._get(environment="ALL")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(self._fqdns(response), ["www.example.com", "www.normal-0001.test"])
        self.assertEqual(response.data["data"]["filters"]["environment"], "all")

    def test_environment_rejects_unknown_value(self):
        response = self._get(environment="staging")

        self.assertEqual(response.status_code, 400)

    def test_filters_default_to_prod(self):
        self.assertEqual(normalize_intel_filters({})["environment"], "prod")
        self.assertEqual(normalize_intel_filters({"env": "lab"})["environment"], "lab")
        self.assertEqual(serialize_filters(normalize_intel_filters({}))["environment"], "prod")
        with self.assertRaises(ValueError):
            normalize_intel_filters({"environment": "staging"})

    def test_export_job_stores_environment_filter(self):
        self.client.credentials(HTTP_X_INTEL_KEY="test-intel-key")
        with mock.patch("dnsrisk.tasks.run_intel_export_job.delay") as delay:
            response = self.client.post(EXPORT_JOBS_URL, {"format": "json"}, format="json")
            lab_response = self.client.post(EXPORT_JOBS_URL, {"format": "json", "environment": "lab"}, format="json")
            bad_response = self.client.post(EXPORT_JOBS_URL, {"format": "json", "environment": "staging"}, format="json")

        # 202 响应不被统一响应包装，job 直接挂在响应体上
        self.assertEqual(response.status_code, 202)
        self.assertEqual(response.data["job"]["filters"]["environment"], "prod")
        self.assertEqual(lab_response.status_code, 202)
        self.assertEqual(lab_response.data["job"]["filters"]["environment"], "lab")
        self.assertEqual(bad_response.status_code, 400)
        self.assertEqual(delay.call_count, 2)

    def test_queryset_applies_environment_filter(self):
        self.assertEqual(intel_verdict_queryset({"environment": "prod"}).count(), 1)
        self.assertEqual(intel_verdict_queryset({"environment": "lab"}).count(), 1)
        self.assertEqual(intel_verdict_queryset({"environment": "all"}).count(), 2)

    def test_create_export_job_defaults_to_prod(self):
        with mock.patch("dnsrisk.tasks.run_intel_export_job.delay"):
            job = create_intel_export_job({"format": "json"})

        self.assertEqual(job.filters_data["environment"], "prod")
