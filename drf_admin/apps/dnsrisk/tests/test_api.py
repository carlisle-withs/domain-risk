from unittest import mock

from django.utils import timezone
from rest_framework.test import APITestCase

from dnsrisk.models import DnsBatchScanJob, DnsBatchScanResult, DnsTrustCandidateBatch, DnsTrustCandidateRecord, DnsTrustDomain, DnsTrustHost, DnsTrustRecordBaseline
from dnsrisk.reporting import DnsRiskReportDependencyUnavailable
from dnsrisk.services import create_scan_job
from oauth.models import Users


class DnsRiskApiTestCase(APITestCase):
    def setUp(self):
        self.user = Users.objects.create_user(username="dnsrisk", password="pass123456", mobile="13800000001")
        self.domain = DnsTrustDomain.objects.create(domain="example.com", environment="prod", owner="sec")
        self.host = DnsTrustHost.objects.create(domain=self.domain, fqdn="www.example.com")
        DnsTrustRecordBaseline.objects.create(
            host=self.host,
            section="answer",
            rrname="www.example.com",
            rrtype="A",
            rrvalue="1.1.1.1",
        )

    def test_requires_authentication(self):
        response = self.client.get("/api/netprobe/dns-trust/domains")
        self.assertIn(response.status_code, (401, 403))

    def test_list_domains(self):
        self.client.force_authenticate(user=self.user)
        response = self.client.get("/api/netprobe/dns-trust/domains")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["data"]["total"], 1)

    def test_list_domains_with_pagination(self):
        DnsTrustDomain.objects.create(domain="alpha.com", environment="prod", owner="sec")
        DnsTrustDomain.objects.create(domain="beta.com", environment="prod", owner="sec")
        self.client.force_authenticate(user=self.user)
        response = self.client.get("/api/netprobe/dns-trust/domains", {"page": 2, "page_size": 1})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["data"]["page"], 2)
        self.assertEqual(response.data["data"]["pageSize"], 1)
        self.assertEqual(response.data["data"]["total"], 3)
        self.assertEqual(len(response.data["data"]["results"]), 1)

    def test_create_host(self):
        self.client.force_authenticate(user=self.user)
        response = self.client.post(
            "/api/netprobe/dns-trust/hosts",
            {
                "domain_id": self.domain.id,
                "fqdn": "api.example.com",
                "baseline_source": "manual",
                "baseline_status": "trusted",
                "allow_wildcard": False,
                "allow_axfr": False,
                "allow_rebind": False,
                "dnssec_expected": False,
                "enabled": True,
                "notes": "",
            },
            format="json",
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["data"]["fqdn"], "api.example.com")

    def test_get_host_baseline(self):
        self.client.force_authenticate(user=self.user)
        response = self.client.get("/api/netprobe/dns-trust/hosts/%s/baseline" % self.host.id)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.data["data"]["records"]), 1)

    def test_import_manifest(self):
        self.client.force_authenticate(user=self.user)
        response = self.client.post(
            "/api/netprobe/dns-trust/import-manifest",
            {
                "format": "json",
                "source_label": "api-test",
                "manifest_text": '{"domains":[{"domain":"seed.example.com","owner":"sec","environment":"prod","key_hosts":["www.seed.example.com"]}]}',
            },
            format="json",
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["data"]["domainCount"], 1)
        self.assertTrue(DnsTrustDomain.objects.filter(domain="seed.example.com", environment="prod").exists())

    def test_get_host_candidates_and_approve(self):
        batch = DnsTrustCandidateBatch.objects.create(
            source_type=DnsTrustCandidateBatch.SOURCE_DISCOVERY,
            source_label="api-test",
            environment="prod",
        )
        DnsTrustCandidateRecord.objects.create(
            batch=batch,
            host=self.host,
            section="answer",
            rrname="www.example.com",
            rrtype="A",
            rrvalue="2.2.2.2",
            ttl_min=120,
            ttl_max=120,
        )
        self.client.force_authenticate(user=self.user)
        response = self.client.get("/api/netprobe/dns-trust/hosts/%s/candidates" % self.host.id)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.data["data"]["batches"]), 1)

        approve_response = self.client.post(
            "/api/netprobe/dns-trust/hosts/%s/approve" % self.host.id,
            {"batch_id": batch.id, "review_note": "approved"},
            format="json",
        )
        self.assertEqual(approve_response.status_code, 200)
        self.assertTrue(DnsTrustRecordBaseline.objects.filter(host=self.host, rrvalue="2.2.2.2").exists())

    def test_bulk_approve_hosts(self):
        second_host = DnsTrustHost.objects.create(domain=self.domain, fqdn="api.example.com", baseline_status="draft")
        batch = DnsTrustCandidateBatch.objects.create(
            source_type=DnsTrustCandidateBatch.SOURCE_DISCOVERY,
            source_label="api-bulk",
            environment="prod",
        )
        DnsTrustCandidateRecord.objects.create(
            batch=batch,
            host=self.host,
            section="answer",
            rrname="www.example.com",
            rrtype="A",
            rrvalue="2.2.2.2",
        )
        DnsTrustCandidateRecord.objects.create(
            batch=batch,
            host=second_host,
            section="answer",
            rrname="api.example.com",
            rrtype="A",
            rrvalue="3.3.3.3",
        )
        self.client.force_authenticate(user=self.user)
        response = self.client.post(
            "/api/netprobe/dns-trust/hosts/bulk-approve",
            {"batch_id": batch.id, "domain_ids": [self.domain.id], "review_note": "bulk"},
            format="json",
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["data"]["hostCount"], 2)
        self.assertTrue(DnsTrustRecordBaseline.objects.filter(host=second_host, rrvalue="3.3.3.3").exists())

    def test_create_and_list_scan_jobs(self):
        self.client.force_authenticate(user=self.user)
        with mock.patch("dnsrisk.services.start_scan_job", return_value=False):
            response = self.client.post(
                "/api/netprobe/dns-trust/scan-jobs",
                {"environment": "prod", "host_ids": [self.host.id], "limit": 1},
                format="json",
            )
        self.assertEqual(response.status_code, 200)
        job_id = response.data["data"]["id"]
        self.assertTrue(DnsBatchScanJob.objects.filter(id=job_id).exists())

        list_response = self.client.get("/api/netprobe/dns-trust/scan-jobs")
        self.assertEqual(list_response.status_code, 200)
        self.assertEqual(list_response.data["data"]["total"], 1)

    def test_scan_job_results_endpoint(self):
        job = create_scan_job(environment="prod", host_ids=[self.host.id], auto_start=False, requested_by=self.user)
        result = DnsBatchScanResult.objects.create(
            job=job,
            domain=self.domain,
            host=self.host,
            status="suspicious",
            severity="high",
            suspicious_count=1,
            summary_message="发现 record_deletion",
            rcode="NXDOMAIN",
            error_kind="",
            risk_types_text='["record_deletion"]',
            evidence_text='{"snapshotId": 1}',
        )
        self.client.force_authenticate(user=self.user)
        detail_response = self.client.get(f"/api/netprobe/dns-trust/scan-jobs/{job.id}")
        self.assertEqual(detail_response.status_code, 200)
        self.assertEqual(detail_response.data["data"]["id"], job.id)

        results_response = self.client.get(f"/api/netprobe/dns-trust/scan-jobs/{job.id}/results")
        self.assertEqual(results_response.status_code, 200)
        self.assertEqual(results_response.data["data"]["total"], 1)
        self.assertEqual(results_response.data["data"]["results"][0]["id"], result.id)

    def test_set_analysis_calculates_dns_risk_sets(self):
        second_host = DnsTrustHost.objects.create(domain=self.domain, fqdn="api.example.com")
        third_host = DnsTrustHost.objects.create(domain=self.domain, fqdn="cdn.example.com")
        job = create_scan_job(
            environment="prod",
            host_ids=[self.host.id, second_host.id, third_host.id],
            auto_start=False,
            requested_by=self.user,
        )
        DnsBatchScanResult.objects.create(
            job=job,
            domain=self.domain,
            host=self.host,
            status="suspicious",
            severity="medium",
            suspicious_count=2,
            summary_message="发现 record_deletion, resolver_divergence",
            rcode="NOERROR",
            error_kind="",
            risk_types_text='["record_deletion","resolver_divergence"]',
            evidence_text='{"confidenceTier":"review_required"}',
        )
        DnsBatchScanResult.objects.create(
            job=job,
            domain=self.domain,
            host=second_host,
            status="suspicious",
            severity="medium",
            suspicious_count=1,
            summary_message="发现 record_deletion",
            rcode="NXDOMAIN",
            error_kind="",
            risk_types_text='["record_deletion"]',
            evidence_text='{"confidenceTier":"review_required"}',
        )
        DnsBatchScanResult.objects.create(
            job=job,
            domain=self.domain,
            host=third_host,
            status="normal",
            severity="",
            suspicious_count=0,
            summary_message="扫描完成，未发现 DNS 异常",
            rcode="NOERROR",
            error_kind="",
            risk_types_text="[]",
            evidence_text="{}",
        )

        self.client.force_authenticate(user=self.user)
        response = self.client.get(
            "/api/netprobe/dns-trust/set-analysis",
            {
                "job_id": job.id,
                "risk_types": "record_deletion,resolver_divergence",
                "operation": "intersection",
            },
        )

        self.assertEqual(response.status_code, 200)
        payload = response.data["data"]
        self.assertEqual(payload["universeCount"], 3)
        self.assertEqual(payload["operations"]["union"]["count"], 2)
        self.assertEqual(payload["operations"]["intersection"]["count"], 1)
        self.assertEqual(payload["operations"]["difference"]["count"], 1)
        self.assertEqual(payload["operations"]["complement"]["count"], 1)
        self.assertEqual(payload["selectedOperation"]["code"], "intersection")
        self.assertEqual(payload["rows"][0]["fqdn"], "www.example.com")

    def test_set_analysis_filters_environment_and_defaults_to_top_risks(self):
        lab_domain = DnsTrustDomain.objects.create(domain="lab.example.com", environment="lab", owner="lab")
        lab_host = DnsTrustHost.objects.create(domain=lab_domain, fqdn="www.lab.example.com")
        prod_job = create_scan_job(environment="prod", host_ids=[self.host.id], auto_start=False, requested_by=self.user)
        lab_job = create_scan_job(environment="lab", host_ids=[lab_host.id], auto_start=False, requested_by=self.user)
        DnsBatchScanResult.objects.create(
            job=prod_job,
            domain=self.domain,
            host=self.host,
            status="suspicious",
            severity="high",
            suspicious_count=1,
            summary_message="发现 refused",
            rcode="REFUSED",
            error_kind="",
            risk_types_text='["refused"]',
            evidence_text='{"confidenceTier":"high_confidence"}',
        )
        DnsBatchScanResult.objects.create(
            job=lab_job,
            domain=lab_domain,
            host=lab_host,
            status="suspicious",
            severity="medium",
            suspicious_count=1,
            summary_message="发现 ns_ip_hijack",
            rcode="NOERROR",
            error_kind="",
            risk_types_text='["ns_ip_hijack"]',
            evidence_text='{"confidenceTier":"review_required"}',
        )

        self.client.force_authenticate(user=self.user)
        response = self.client.get("/api/netprobe/dns-trust/set-analysis", {"environment": "lab", "operation": "union"})

        self.assertEqual(response.status_code, 200)
        payload = response.data["data"]
        self.assertEqual(payload["universeCount"], 1)
        self.assertEqual(payload["filters"]["riskTypes"], ["ns_ip_hijack"])
        self.assertEqual(payload["sets"][0]["count"], 1)
        self.assertEqual(payload["rows"][0]["fqdn"], "www.lab.example.com")

    @mock.patch("dnsrisk.set_analysis.connections")
    def test_set_analysis_merges_active_and_passive_sets(self, mocked_connections):
        job = create_scan_job(environment="prod", host_ids=[self.host.id], auto_start=False, requested_by=self.user)
        DnsBatchScanResult.objects.create(
            job=job,
            domain=self.domain,
            host=self.host,
            status="suspicious",
            severity="high",
            suspicious_count=1,
            summary_message="发现 refused",
            rcode="REFUSED",
            error_kind="",
            risk_types_text='["refused"]',
            evidence_text='{"confidenceTier":"high_confidence"}',
        )
        cursor = mocked_connections.__getitem__.return_value.cursor.return_value.__enter__.return_value
        cursor.description = [("alertType",), ("queryDomain",), ("alertCount",), ("latestTime",), ("serverIps",)]
        cursor.fetchall.return_value = [("gtld error", "www.example.com", 3, timezone.now(), "1.1.1.1,8.8.8.8")]

        self.client.force_authenticate(user=self.user)
        response = self.client.get(
            "/api/netprobe/dns-trust/set-analysis",
            {
                "sources": "both",
                "job_id": job.id,
                "set_codes": "active:refused,passive:gtld error",
                "operation": "intersection",
            },
        )

        self.assertEqual(response.status_code, 200)
        payload = response.data["data"]
        self.assertEqual(payload["sourceSummary"]["activeCount"], 1)
        self.assertEqual(payload["sourceSummary"]["passiveCount"], 1)
        self.assertEqual(payload["sourceSummary"]["overlapCount"], 1)
        self.assertEqual(payload["operations"]["intersection"]["count"], 1)
        self.assertEqual(payload["rows"][0]["fqdn"], "www.example.com")
        self.assertIn("主动检测", payload["rows"][0]["sourceLabels"])
        self.assertIn("被动检测", payload["rows"][0]["sourceLabels"])
        self.assertIn("被动 GTLD 异常", payload["rows"][0]["passiveAlertLabels"])

    @mock.patch("dnsrisk.set_analysis.connections")
    def test_set_analysis_passive_only_handles_bad_json_absence_by_sql_group(self, mocked_connections):
        cursor = mocked_connections.__getitem__.return_value.cursor.return_value.__enter__.return_value
        cursor.description = [("alertType",), ("queryDomain",), ("alertCount",), ("latestTime",), ("serverIps",)]
        cursor.fetchall.return_value = [("ip hijack", "risk.example.com", 2, timezone.now(), "2.2.2.2")]

        self.client.force_authenticate(user=self.user)
        response = self.client.get(
            "/api/netprobe/dns-trust/set-analysis",
            {
                "sources": "passive",
                "set_codes": "passive:ip hijack",
                "operation": "union",
            },
        )

        self.assertEqual(response.status_code, 200)
        payload = response.data["data"]
        self.assertEqual(payload["universeCount"], 1)
        self.assertEqual(payload["sets"][0]["code"], "passive:ip hijack")
        self.assertEqual(payload["rows"][0]["passiveAlertCount"], 2)

    def test_set_analysis_paginates_operation_rows(self):
        job = create_scan_job(environment="prod", host_ids=[self.host.id], auto_start=False, requested_by=self.user)
        for index in range(5):
            host = DnsTrustHost.objects.create(domain=self.domain, fqdn=f"page-{index}.example.com")
            DnsBatchScanResult.objects.create(
                job=job,
                domain=self.domain,
                host=host,
                status="suspicious",
                severity="medium",
                suspicious_count=1,
                summary_message="发现 refused",
                rcode="REFUSED",
                error_kind="",
                risk_types_text='["refused"]',
                evidence_text='{"confidenceTier":"high_confidence"}',
            )

        self.client.force_authenticate(user=self.user)
        response = self.client.get(
            "/api/netprobe/dns-trust/set-analysis",
            {
                "job_id": job.id,
                "risk_types": "refused",
                "operation": "union",
                "page": 2,
                "page_size": 2,
            },
        )

        self.assertEqual(response.status_code, 200)
        payload = response.data["data"]
        self.assertEqual(payload["pagination"]["page"], 2)
        self.assertEqual(payload["pagination"]["pageSize"], 2)
        self.assertEqual(payload["pagination"]["total"], 5)
        self.assertEqual(payload["pagination"]["totalPages"], 3)
        self.assertEqual(len(payload["rows"]), 2)

    def test_get_ownership_kpis(self):
        self.client.force_authenticate(user=self.user)
        response = self.client.get("/api/netprobe/dns-trust/ownership-kpis", {"environment": "prod"})
        self.assertEqual(response.status_code, 200)
        self.assertGreaterEqual(response.data["data"]["supportedMethodCount"], 3)
        self.assertIn("accuracyPercent", response.data["data"])

    def test_scan_job_report_requires_authentication(self):
        job = create_scan_job(environment="prod", host_ids=[self.host.id], auto_start=False, requested_by=self.user)
        job.status = DnsBatchScanJob.STATUS_COMPLETED
        job.started_at = timezone.now()
        job.finished_at = timezone.now()
        job.save(update_fields=["status", "started_at", "finished_at", "update_time"])
        response = self.client.get(f"/api/netprobe/dns-trust/scan-jobs/{job.id}/report")
        self.assertIn(response.status_code, (401, 403))

    def test_scan_job_report_requires_completed_status(self):
        job = create_scan_job(environment="prod", host_ids=[self.host.id], auto_start=False, requested_by=self.user)
        self.client.force_authenticate(user=self.user)
        response = self.client.get(f"/api/netprobe/dns-trust/scan-jobs/{job.id}/report")
        self.assertEqual(response.status_code, 409)

    def test_scan_job_report_not_found(self):
        self.client.force_authenticate(user=self.user)
        response = self.client.get("/api/netprobe/dns-trust/scan-jobs/999999/report")
        self.assertEqual(response.status_code, 404)

    def test_scan_job_report_returns_pdf(self):
        job = create_scan_job(environment="prod", host_ids=[self.host.id], auto_start=False, requested_by=self.user)
        job.status = DnsBatchScanJob.STATUS_COMPLETED
        job.started_at = timezone.now()
        job.finished_at = timezone.now()
        job.save(update_fields=["status", "started_at", "finished_at", "update_time"])
        self.client.force_authenticate(user=self.user)
        with mock.patch("dnsrisk.views.build_scan_job_risk_report_pdf", return_value=b"%PDF-1.4\nunit-test\n"):
            response = self.client.get(f"/api/netprobe/dns-trust/scan-jobs/{job.id}/report")
        self.assertEqual(response.status_code, 200)
        self.assertIn("application/pdf", response["Content-Type"])
        self.assertIn(f'dns-risk-report-job-{job.id}.pdf', response["Content-Disposition"])
        self.assertGreater(len(response.content), 8)

    def test_scan_job_report_dependency_error(self):
        job = create_scan_job(environment="prod", host_ids=[self.host.id], auto_start=False, requested_by=self.user)
        job.status = DnsBatchScanJob.STATUS_COMPLETED
        job.started_at = timezone.now()
        job.finished_at = timezone.now()
        job.save(update_fields=["status", "started_at", "finished_at", "update_time"])
        self.client.force_authenticate(user=self.user)
        with mock.patch(
            "dnsrisk.views.build_scan_job_risk_report_pdf",
            side_effect=DnsRiskReportDependencyUnavailable("报告渲染依赖不可用: 缺少 playwright"),
        ):
            response = self.client.get(f"/api/netprobe/dns-trust/scan-jobs/{job.id}/report")
        self.assertEqual(response.status_code, 503)

    def test_create_monitor_profile(self):
        self.client.force_authenticate(user=self.user)
        response = self.client.post(
            "/api/netprobe/dns-trust/monitor-profiles",
            {
                "name": "prod-60s",
                "environment": "prod",
                "interval_seconds": 60,
                "target_detection_seconds": 120,
                "resolver": "223.5.5.5",
                "resolver_pool": ["223.5.5.5", "119.29.29.29"],
                "timeout": 2,
                "concurrency": 5,
            },
            format="json",
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["data"]["name"], "prod-60s")
