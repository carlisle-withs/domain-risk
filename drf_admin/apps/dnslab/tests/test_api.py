from unittest import mock

from rest_framework.test import APITestCase

from oauth.models import Users


class DnsLabApiTestCase(APITestCase):
    def setUp(self):
        self.user = Users.objects.create_user(username="dnslab", password="pass123456", mobile="13800000000")

    def test_requires_authentication(self):
        response = self.client.get("/api/dns-lab/meta")
        self.assertIn(response.status_code, (401, 403))

    def test_meta_returns_payload_for_authenticated_user(self):
        self.client.force_authenticate(user=self.user)
        with mock.patch("dnslab.views.get_meta_payload", return_value={"labName": "DNS Threat Lab"}):
            response = self.client.get("/api/dns-lab/meta")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["data"]["labName"], "DNS Threat Lab")

    def test_scenario_activate_calls_service(self):
        self.client.force_authenticate(user=self.user)
        payload = {"running": True}
        with mock.patch("dnslab.views.set_dynamic_scenario") as set_state, mock.patch(
            "dnslab.views.get_status_payload", return_value=payload
        ):
            response = self.client.post("/api/dns-lab/scenarios/wildcard_poisoning/activate", {}, format="json")
        self.assertEqual(response.status_code, 200)
        set_state.assert_called_once_with("wildcard_poisoning", active=True)
        self.assertTrue(response.data["data"]["running"])

    def test_query_validation_rejects_axfr_over_udp(self):
        self.client.force_authenticate(user=self.user)
        response = self.client.post(
            "/api/dns-lab/query",
            {
                "name": "axfr-0001.test",
                "record_type": "AXFR",
                "transport": "udp",
                "server_mode": "resolver",
                "edns": True,
                "dnssec": False,
            },
            format="json",
        )
        self.assertEqual(response.status_code, 400)

    def test_query_success_returns_service_payload(self):
        self.client.force_authenticate(user=self.user)
        expected = {
            "name": "www.normal-0001.test",
            "record_type": "A",
            "transport": "udp",
            "server_mode": "resolver",
            "edns": True,
            "dnssec": False,
            "raw_output": "ok",
            "success": True,
            "rcode": "NOERROR",
            "answer": ["www.normal-0001.test. 300 IN A 203.0.113.100"],
            "authority": [],
            "additional": [],
            "latency_ms": 10,
        }
        with mock.patch("dnslab.views.run_query", return_value=expected):
            response = self.client.post(
                "/api/dns-lab/query",
                {
                    "name": "www.normal-0001.test",
                    "record_type": "A",
                    "transport": "udp",
                    "server_mode": "resolver",
                    "edns": True,
                    "dnssec": False,
                },
                format="json",
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["data"]["rcode"], "NOERROR")

    def test_trusted_import_returns_payload(self):
        self.client.force_authenticate(user=self.user)
        expected = {"importedHostCount": 2, "importedRecordCount": 8, "skippedHosts": []}
        with mock.patch("dnslab.views.import_lab_trusted_baseline", return_value=expected):
            response = self.client.post("/api/dns-lab/trusted/import", {}, format="json")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["data"]["importedHostCount"], 2)

    def test_create_demo_run_returns_payload(self):
        self.client.force_authenticate(user=self.user)
        expected = {"id": 7, "status": "running", "seed": "demo-seed", "riskTimeline": []}
        with mock.patch("dnslab.views.create_demo_run", return_value=expected):
            response = self.client.post("/api/dns-lab/demo-runs", {"seed": "demo-seed"}, format="json")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["data"]["id"], 7)

    def test_demo_run_detail_returns_payload(self):
        self.client.force_authenticate(user=self.user)
        run = mock.Mock()
        with mock.patch("dnslab.views.get_demo_run", return_value=run), mock.patch(
            "dnslab.views.build_demo_run_payload",
            return_value={"id": 8, "status": "completed", "riskTimeline": []},
        ):
            response = self.client.get("/api/dns-lab/demo-runs/8")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["data"]["id"], 8)

    def test_demo_run_report_returns_pdf(self):
        self.client.force_authenticate(user=self.user)
        with mock.patch("dnslab.views.build_demo_run_risk_report_pdf", return_value=b"%PDF-1.4\ndemo\n"):
            response = self.client.get("/api/dns-lab/demo-runs/5/report")
        self.assertEqual(response.status_code, 200)
        self.assertIn("application/pdf", response["Content-Type"])
        self.assertIn("dns-lab-demo-report-5.pdf", response["Content-Disposition"])

    def test_midterm_review_start_returns_running_payload(self):
        self.client.force_authenticate(user=self.user)
        expected = {"id": 12, "status": "pending", "progressPercent": 0, "statistics": {"totalSamples": 215, "negativeSamples": 5}}
        run = mock.Mock(id=12)
        with mock.patch("dnslab.views.create_midterm_review_run", return_value=run) as create_run, mock.patch(
            "dnslab.views.build_midterm_review_run_payload",
            return_value=expected,
        ) as build_payload:
            response = self.client.post("/api/dns-lab/midterm-review/runs", {"autoStart": False}, format="json")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["data"]["id"], 12)
        self.assertEqual(response.data["data"]["statistics"]["totalSamples"], 215)
        self.assertEqual(response.data["data"]["statistics"]["negativeSamples"], 5)
        create_run.assert_called_once_with(requested_by=self.user, seed="", auto_start=False)
        build_payload.assert_called_once_with(12)

    def test_midterm_review_list_returns_history(self):
        self.client.force_authenticate(user=self.user)
        expected = {"results": [{"id": 9, "status": "completed"}], "total": 1, "page": 1, "pageSize": 20, "totalPages": 1}
        with mock.patch("dnslab.views.list_midterm_review_runs", return_value=expected):
            response = self.client.get("/api/dns-lab/midterm-review/runs")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["data"]["total"], 1)

    def test_midterm_review_detail_returns_statistics_and_samples(self):
        self.client.force_authenticate(user=self.user)
        expected = {
            "id": 15,
            "status": "completed",
            "statistics": {
                "tp": 210,
                "tn": 5,
                "fp": 0,
                "fn": 0,
                "accuracy": 100.0,
                "riskTimelinessStats": [{"riskType": "unreach", "avgDetectionSeconds": 30}],
                "overallTimeliness": {"avgDetectionSeconds": 30, "sampleCount": 210, "qualified": True},
                "negativeCaseStats": [{"sampleCode": "DNS-NORMAL-01", "tn": 1, "fp": 0, "filterStatuses": ["filtered"]}],
                "methodModuleSummary": [{"methodCode": "negative_filter", "sampleCount": 5, "qualified": True}],
                "reviewChecklist": [{"step": 1, "title": "启动与前置条件", "summary": "ok"}],
            },
            "samples": [
                {
                    "sampleCode": "DNS-RISK-01-R01-01",
                    "outcome": "TP",
                    "firstRetestAt": "2026-06-15T10:00:00+08:00",
                    "confirmedAt": "2026-06-15T10:00:00+08:00",
                    "filterStatus": "final_alert",
                    "evidenceIds": [101, 202],
                    "methodResults": [{"methodCode": "composite_judgement"}],
                    "timelinessRecord": {"effectiveDetectionAt": "2026-06-15T10:00:00+08:00"},
                }
            ],
        }
        with mock.patch("dnslab.views.build_midterm_review_run_payload", return_value=expected):
            response = self.client.get("/api/dns-lab/midterm-review/runs/15")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["data"]["statistics"]["tp"], 210)
        self.assertEqual(response.data["data"]["statistics"]["tn"], 5)
        self.assertEqual(response.data["data"]["statistics"]["overallTimeliness"]["sampleCount"], 210)
        self.assertEqual(response.data["data"]["samples"][0]["filterStatus"], "final_alert")
        self.assertEqual(response.data["data"]["samples"][0]["methodResults"][0]["methodCode"], "composite_judgement")
        self.assertEqual(response.data["data"]["samples"][0]["outcome"], "TP")

    def test_midterm_review_cancel_marks_run_cancelled(self):
        self.client.force_authenticate(user=self.user)
        with mock.patch("dnslab.views.cancel_midterm_review_run", return_value={"id": 17, "status": "cancelled"}) as cancel_run:
            response = self.client.post("/api/dns-lab/midterm-review/runs/17/cancel", {}, format="json")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["data"]["status"], "cancelled")
        cancel_run.assert_called_once_with(17)

    def test_midterm_review_step_execute_returns_step_payload(self):
        self.client.force_authenticate(user=self.user)
        expected = {"id": 21, "stepNo": 1, "status": "completed", "summaryMessage": "环境就绪"}
        with mock.patch("dnslab.views.execute_midterm_review_step", return_value=expected) as execute_step:
            response = self.client.post("/api/dns-lab/midterm-review/runs/17/steps/1/execute", {}, format="json")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["data"]["stepNo"], 1)
        self.assertEqual(response.data["data"]["status"], "completed")
        execute_step.assert_called_once_with(17, 1, executed_by=self.user)

    def test_midterm_review_step_execute_returns_409_when_out_of_order(self):
        self.client.force_authenticate(user=self.user)
        with mock.patch("dnslab.views.execute_midterm_review_step", side_effect=RuntimeError("仅允许按顺序执行下一步")):
            response = self.client.post("/api/dns-lab/midterm-review/runs/17/steps/3/execute", {}, format="json")
        self.assertEqual(response.status_code, 409)
