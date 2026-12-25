import json
from datetime import timedelta
from unittest import mock

from django.test import override_settings
from django.utils import timezone
from rest_framework.test import APITestCase

from dnsrisk.intel_open import (
    create_intel_export_job,
    intel_verdict_queryset,
    normalize_intel_filters,
    serialize_filters,
)
from dnsrisk.intel_scan import _copy_prod_baseline_to_temp_host
from dnsrisk.services import probe_tld_root_verdict
from dnsrisk.models import (
    DnsObservationSnapshot,
    DnsRiskVerdictLatest,
    DnsTrustDelegationBaseline,
    DnsTrustDomain,
    DnsTrustHost,
    DnsTrustRecordBaseline,
    DnsTrustTldBaseline,
    IntelScanTask,
    IntelScanTaskDomain,
)

VERDICTS_URL = "/api/netprobe/dns-trust/intel/verdicts"
EXPORT_JOBS_URL = "/api/netprobe/dns-trust/intel/export-jobs"
SCAN_TASKS_URL = "/api/netprobe/dns-trust/intel/scan-tasks"


@override_settings(INTEL_OPEN_API_KEYS=["test-intel-key"], INTEL_OPEN_API_KEY_FILE="")
class IntelVerdictFeedTestCase(APITestCase):
    def setUp(self):
        prod_domain = DnsTrustDomain.objects.create(domain="example.com", environment="prod")
        lab_domain = DnsTrustDomain.objects.create(domain="normal-0001.test", environment="lab")
        self.prod_host = DnsTrustHost.objects.create(domain=prod_domain, fqdn="www.example.com")
        self.lab_host = DnsTrustHost.objects.create(domain=lab_domain, fqdn="www.normal-0001.test")
        DnsRiskVerdictLatest.objects.create(host=self.prod_host, risk_type="tld_deleted", status="normal", severity="medium")
        DnsRiskVerdictLatest.objects.create(host=self.lab_host, risk_type="unreach", status="suspicious", severity="high")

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

    def test_verdicts_server_time_is_captured_before_query(self):
        import dnsrisk.intel_open as intel_open

        before = timezone.now().replace(microsecond=123456)
        after = before + timedelta(seconds=5)
        calls = []

        def fake_now():
            calls.append(1)
            return before if len(calls) == 1 else after

        class FakeQuerySet(object):
            def count(self):
                intel_open.timezone.now()
                return 0

            def __getitem__(self, item):
                return []

        with mock.patch.object(intel_open.timezone, "now", side_effect=fake_now), mock.patch.object(
            intel_open, "intel_verdict_queryset", return_value=FakeQuerySet()
        ):
            payload = intel_open.intel_verdicts_payload({})

        self.assertEqual(payload["serverTime"], before.isoformat())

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

    def test_risk_type_filter_accepts_camel_case(self):
        # 第三方平台传的是 riskType，视图不能只认 risk_type
        camel = self._get(environment="all", riskType="unreach")
        snake = self._get(risk_type="tld_deleted")

        self.assertEqual(camel.status_code, 200)
        self.assertEqual(self._fqdns(camel), ["www.normal-0001.test"])
        self.assertEqual(camel.data["data"]["total"], 1)
        self.assertEqual(camel.data["data"]["filters"]["riskType"], "unreach")
        self.assertEqual(self._fqdns(snake), ["www.example.com"])
        self.assertEqual(normalize_intel_filters({"riskType": "tld_deleted"})["risk_type"], "tld_deleted")

    def test_status_filter_combines_with_risk_type(self):
        response = self._get(environment="all", riskType="unreach", status="normal")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["data"]["total"], 0)

    def test_updated_since_accepts_camel_case_and_rejects_invalid(self):
        future = self._get(updatedSince="2030-01-01T00:00:00")
        past = self._get(updatedSince="2020-01-01T00:00:00")

        self.assertEqual(future.data["data"]["total"], 0)
        self.assertEqual(past.data["data"]["total"], 1)
        self.assertEqual(self._get(updatedSince="yesterday").status_code, 400)
        self.assertEqual(self._get(updated_since="yesterday").status_code, 400)

    def test_verdicts_payload_includes_complete_analysis_report(self):
        response = self._get(environment="all")

        self.assertEqual(response.status_code, 200)
        report = response.data["data"]["report"]
        self.assertIn("methodCatalog", report)
        self.assertIn("dnsServiceQuality", report)
        self.assertIn("dnsTrafficAnomalies", report)
        self.assertIn("passiveMeasurement", report)
        self.assertEqual(len(report["methodCatalog"]), 13)
        self.assertEqual(report["environment"], "all")
        self.assertEqual(len(report["riskScope"]["categories"]), 3)

    def test_normal_verdict_carries_no_severity_or_confidence(self):
        response = self._get(risk_type="tld_deleted")
        record = response.data["data"]["results"][0]

        # "未发现异常"的判定不能带严重级别和置信档位，否则会被下游当成高危情报展示
        self.assertEqual(record["status"], "normal")
        self.assertEqual(record["severity"], "")
        self.assertEqual(record["confidenceTier"], "")
        self.assertEqual(record["confidenceLabel"], "")

    def test_suspicious_verdict_keeps_severity_and_confidence(self):
        response = self._get(environment="all", riskType="unreach")
        record = response.data["data"]["results"][0]

        self.assertEqual(record["status"], "suspicious")
        self.assertEqual(record["severity"], "high")
        self.assertNotEqual(record["confidenceTier"], "")
        self.assertNotEqual(record["confidenceLabel"], "")

    def test_severity_filter_returns_only_suspicious_verdicts(self):
        # 正常判定不输出严重级别，按严重级别筛选时不能把它们带出来
        high = self._get(environment="all", severity="high")
        medium = self._get(environment="all", severity="medium")

        self.assertEqual(high.status_code, 200)
        self.assertEqual([(item["fqdn"], item["severity"]) for item in high.data["data"]["results"]], [("www.normal-0001.test", "high")])
        # 库里那条 normal 判定的 severity 是 medium，但它不对外输出，也不应被筛出
        self.assertEqual(medium.data["data"]["total"], 0)

    def test_risk_group_filter(self):
        group = self._get(environment="all", riskGroup="tld_disappearance")
        other = self._get(environment="all", risk_group="root_isolation_blinding")
        unknown = self._get(environment="all", riskGroup="not-a-group")

        self.assertEqual(self._fqdns(group), ["www.example.com"])
        self.assertEqual(self._fqdns(other), ["www.normal-0001.test"])
        self.assertEqual(unknown.data["data"]["total"], 0)
        self.assertEqual(group.data["data"]["filters"]["riskGroup"], "tld_disappearance")

    def test_confidence_tier_filter_returns_only_suspicious_matching_tier(self):
        high = self._get(environment="all", confidenceTier="high_confidence")
        review = self._get(environment="all", confidence_tier="review_required")
        unknown = self._get(environment="all", confidenceTier="unknown")

        self.assertEqual(self._fqdns(high), ["www.normal-0001.test"])
        self.assertEqual(review.data["data"]["total"], 0)
        self.assertEqual(unknown.data["data"]["total"], 0)
        self.assertEqual(high.data["data"]["filters"]["confidenceTier"], "high_confidence")

    def test_method_code_filter(self):
        tld = self._get(environment="all", methodCode="root_tld_delegation_validation")
        avail = self._get(environment="all", method_code="availability_baseline_validation")
        unknown = self._get(environment="all", methodCode="not-a-method")

        self.assertEqual(self._fqdns(tld), ["www.example.com"])
        self.assertEqual(self._fqdns(avail), ["www.normal-0001.test"])
        self.assertEqual(unknown.data["data"]["total"], 0)
        self.assertEqual(tld.data["data"]["filters"]["methodCode"], "root_tld_delegation_validation")

    def test_updated_until_filter(self):
        past = self._get(environment="all", updatedUntil="2020-01-01T00:00:00")
        future = self._get(environment="all", updated_until="2030-01-01T00:00:00")
        invalid = self._get(updatedUntil="tomorrow")

        self.assertEqual(past.data["data"]["total"], 0)
        self.assertEqual(future.data["data"]["total"], 2)
        self.assertEqual(invalid.status_code, 400)


@override_settings(INTEL_OPEN_API_KEYS=["test-intel-key"], INTEL_OPEN_API_KEY_FILE="")
class IntelExactFqdnQueryTestCase(APITestCase):
    def setUp(self):
        self.prod_domain = DnsTrustDomain.objects.create(domain="hao123.com", environment="prod")
        self.apex_host = DnsTrustHost.objects.create(domain=self.prod_domain, fqdn="hao123.com")
        DnsRiskVerdictLatest.objects.create(
            host=self.apex_host,
            risk_type="tld_deleted",
            status="suspicious",
            severity="high",
            summary_message="apex suspicious",
        )
        self.task = IntelScanTask.objects.create(
            status=IntelScanTask.STATUS_COMPLETED,
            total_domains=1,
            processed_domains=1,
            finished_at=timezone.now(),
        )
        IntelScanTaskDomain.objects.create(
            task=self.task,
            domain="hao123.com",
            fqdn="www.hao123.com",
            status="suspicious",
            severity="high",
            suspicious_count=1,
            summary_message="www suspicious",
            risk_types_text=json.dumps(["tld_deleted"]),
            evidence_text=json.dumps(
                {
                    "verdicts": [
                        {
                            "riskType": "tld_deleted",
                            "methodCode": "availability_baseline_validation",
                            "methodLabel": "服务可达性与记录基线校验",
                            "status": "suspicious",
                            "severity": "high",
                            "confidenceTier": "high_confidence",
                            "confidenceLabel": "高置信异常",
                            "summary": "www root tld deleted",
                            "detectedAt": timezone.now().isoformat(),
                            "snapshotId": 123,
                            "evidence": {"mode": "tld_deleted"},
                        },
                        {
                            "riskType": "unreach",
                            "methodCode": "availability_baseline_validation",
                            "methodLabel": "服务可达性与记录基线校验",
                            "status": "normal",
                            "summary": "root ok",
                            "evidence": {},
                        },
                    ]
                }
            ),
        )

    def _get(self, **params):
        self.client.credentials(HTTP_X_INTEL_KEY="test-intel-key")
        return self.client.get(VERDICTS_URL, params)

    def test_exact_fqdn_includes_latest_completed_scan_task_result(self):
        response = self._get(fqdn="www.hao123.com", status="suspicious", environment="prod")

        self.assertEqual(response.status_code, 200)
        data = response.data["data"]
        self.assertEqual(data["total"], 1)
        record = data["results"][0]
        self.assertEqual(record["fqdn"], "www.hao123.com")
        self.assertEqual(record["riskType"], "tld_deleted")
        self.assertEqual(record["status"], "suspicious")
        self.assertEqual(record["source"], "scan_task")
        self.assertEqual(record["taskId"], self.task.id)

    def test_exact_fqdn_does_not_match_apex_or_other_subdomain(self):
        apex = self._get(fqdn="hao123.com", environment="prod")
        missing = self._get(fqdn="m.hao123.com", environment="prod")

        self.assertEqual([item["fqdn"] for item in apex.data["data"]["results"]], ["hao123.com"])
        self.assertEqual(missing.data["data"]["total"], 0)

    def test_domain_param_is_treated_as_exact_fqdn(self):
        response = self._get(domain="www.hao123.com", status="suspicious", environment="prod")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["data"]["total"], 1)
        self.assertEqual(response.data["data"]["results"][0]["fqdn"], "www.hao123.com")

    def test_exact_fqdn_without_status_returns_all_scan_task_verdicts(self):
        response = self._get(fqdn="www.hao123.com", environment="prod")

        self.assertEqual(response.status_code, 200)
        risk_types = sorted(item["riskType"] for item in response.data["data"]["results"])
        self.assertEqual(risk_types, ["tld_deleted", "unreach"])

    def test_scan_task_results_accepts_domain_alias(self):
        self.client.credentials(HTTP_X_INTEL_KEY="test-intel-key")
        response = self.client.get(
            "%s/%s/results" % (SCAN_TASKS_URL, self.task.id),
            {"domain": "www.hao123.com"},
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["data"]["total"], 1)
        self.assertEqual(response.data["data"]["results"][0]["fqdn"], "www.hao123.com")


@override_settings(INTEL_OPEN_API_KEYS=["test-intel-key"], INTEL_OPEN_API_KEY_FILE="")
class IntelScanTaskTestCase(APITestCase):
    def _create(self, payload):
        self.client.credentials(HTTP_X_INTEL_KEY="test-intel-key")
        with mock.patch("dnsrisk.tasks.run_intel_scan_task.delay") as delay:
            response = self.client.post(SCAN_TASKS_URL, payload, format="json")
        return response, delay

    def test_create_task_always_includes_apex_next_to_prefixes(self):
        # 带前缀时主域本身也要测，不能只测 www./mail. 这几个子域
        response, delay = self._create({"domains": ["example.com"], "prefixes": ["www", "mail"]})

        self.assertEqual(response.status_code, 202)
        fqdns = sorted(IntelScanTaskDomain.objects.filter(task__id=response.data["task"]["id"]).values_list("fqdn", flat=True))
        self.assertEqual(fqdns, ["example.com", "mail.example.com", "www.example.com"])
        self.assertEqual(response.data["task"]["totalDomains"], 1)
        delay.assert_called_once()

    def test_create_task_without_prefixes_keeps_apex_only(self):
        response, _ = self._create({"domains": ["example.com"]})

        self.assertEqual(response.status_code, 202)
        fqdns = list(IntelScanTaskDomain.objects.filter(task__id=response.data["task"]["id"]).values_list("fqdn", flat=True))
        self.assertEqual(fqdns, ["example.com"])

    def test_create_task_rejects_invalid_domains_before_dispatch(self):
        response, delay = self._create({"domains": ["not a domain"]})

        self.assertEqual(response.status_code, 400)
        delay.assert_not_called()

    def test_create_task_groups_mixed_apex_and_subdomains(self):
        response, delay = self._create(
            {"domains": ["example.com", "www.example.com", "api.example.com"]}
        )

        self.assertEqual(response.status_code, 202)
        rows = sorted(
            IntelScanTaskDomain.objects.filter(task__id=response.data["task"]["id"]).values_list(
                "domain", "fqdn"
            )
        )
        self.assertEqual(
            rows,
            [
                ("example.com", "api.example.com"),
                ("example.com", "example.com"),
                ("example.com", "www.example.com"),
            ],
        )
        self.assertEqual(response.data["task"]["totalDomains"], 1)
        self.assertEqual(response.data["task"]["totalTargets"], 3)
        delay.assert_called_once()

    def test_create_task_infers_zone_for_subdomain_only_input(self):
        response, _ = self._create({"domains": ["www.xyz.gov.cn"]})

        self.assertEqual(response.status_code, 202)
        rows = list(
            IntelScanTaskDomain.objects.filter(task__id=response.data["task"]["id"]).values_list(
                "domain", "fqdn"
            )
        )
        self.assertEqual(rows, [("xyz.gov.cn", "www.xyz.gov.cn")])
        self.assertEqual(response.data["task"]["totalDomains"], 1)

    def test_create_task_deduplicates_mixed_input_with_prefixes(self):
        response, _ = self._create(
            {"domains": ["example.com", "www.example.com"], "prefixes": ["www"]}
        )

        self.assertEqual(response.status_code, 202)
        fqdns = sorted(
            IntelScanTaskDomain.objects.filter(task__id=response.data["task"]["id"]).values_list(
                "fqdn", flat=True
            )
        )
        self.assertEqual(fqdns, ["example.com", "www.example.com", "www.www.example.com"])
        self.assertEqual(fqdns.count("www.example.com"), 1)
        self.assertEqual(response.data["task"]["totalDomains"], 1)

@override_settings(INTEL_OPEN_API_KEYS=["test-intel-key"], INTEL_OPEN_API_KEY_FILE="")
class IntelScanBaselineCopyTestCase(APITestCase):
    def test_copy_prod_baseline_to_temp_host(self):
        prod_domain = DnsTrustDomain.objects.create(domain="xincheping.com", environment="prod")
        prod_host = DnsTrustHost.objects.create(
            domain=prod_domain,
            fqdn="xincheping.com",
            baseline_status=DnsTrustHost.STATUS_TRUSTED,
            baseline_egress_version="egress-v1",
        )
        DnsTrustRecordBaseline.objects.create(
            host=prod_host,
            section="answer",
            rrname="xincheping.com",
            rrtype="NS",
            rrvalue="dns21.hichina.com.",
            ttl_min=3600,
            ttl_max=3600,
            is_required=True,
            egress_version="egress-v1",
        )
        DnsTrustDelegationBaseline.objects.create(
            host=prod_host,
            egress_version="egress-v1",
            ns_names_text='["dns21.hichina.com", "dns22.hichina.com"]',
            glue_ips_text='["120.76.107.38"]',
        )
        lab_domain = DnsTrustDomain.objects.create(domain="xincheping.com", environment="lab")
        temp_host = DnsTrustHost.objects.create(
            domain=lab_domain,
            fqdn="xincheping.com",
            baseline_status=DnsTrustHost.STATUS_TRUSTED,
        )

        copied = _copy_prod_baseline_to_temp_host(temp_host, prod_host)

        self.assertTrue(copied)
        temp_host.refresh_from_db()
        self.assertEqual(temp_host.baseline_egress_version, "egress-v1")
        self.assertEqual(
            list(
                DnsTrustRecordBaseline.objects.filter(host=temp_host).values_list(
                    "rrname", "rrtype", "rrvalue", "egress_version"
                )
            ),
            [("xincheping.com", "NS", "dns21.hichina.com.", "egress-v1")],
        )
        temp_delegation = DnsTrustDelegationBaseline.objects.get(host=temp_host)
        self.assertEqual(temp_delegation.ns_names, ["dns21.hichina.com", "dns22.hichina.com"])
        self.assertEqual(temp_delegation.glue_ips, ["120.76.107.38"])


@override_settings(INTEL_OPEN_API_KEYS=["test-intel-key"], INTEL_OPEN_API_KEY_FILE="")
class IntelScanExecutionTestCase(APITestCase):
    @staticmethod
    def _fake_probe_result(target, options):
        record = {
            "step_index": 1,
            "repeat_index": 1,
            "query_name": target,
            "query_type": "A",
            "transport": "udp",
            "server_mode": "resolver",
            "section": "answer",
            "rrname": target,
            "rrtype": "A",
            "rrvalue": "1.1.1.1",
            "ttl": 300,
            "value_kind": "ip",
            "ip_class": "public",
            "raw_line": "%s 300 IN A 1.1.1.1" % target,
        }
        return {
            "success": True,
            "status": "success",
            "resolved_target": "1.1.1.1",
            "latency_ms": 5.0,
            "error_code": "",
            "error_message": "",
            "raw_payload": {},
            "detail": {
                "observation_payload": {
                    "fqdn": target,
                    "host_id": options.get("hostId"),
                    "zone_domain": "nobaseline.example",
                    "resolver_ip": "8.8.8.8",
                    "server_mode": "resolver",
                    "compare_with_trust": True,
                    "status": "success",
                    "summary_message": "NOERROR / answers=1",
                    "latency_ms": 5.0,
                    "rcode": "NOERROR",
                    "error_code": "",
                    "error_kind": "",
                    "query_plan": options["query_plan"],
                    "raw_output": "",
                    "flags": {
                        "rootServiceProbe": {
                            "available": True, "evaluable": True, "source": "rootServiceProbe",
                            "serverCount": 2, "successCount": 2, "failureCount": 0,
                            "allFailed": False, "failureMode": "",
                            "outcomes": [
                                {"server": "198.41.0.4", "success": True, "rcode": "NOERROR", "errorKind": ""},
                                {"server": "199.9.14.201", "success": True, "rcode": "NOERROR", "errorKind": ""},
                            ],
                        },
                        "tldRootProbe": {
                            "available": True, "evaluable": True, "source": "tldRootProbe",
                            "serverCount": 2, "successCount": 2, "failureCount": 0,
                            "outcomes": [
                                {"server": "198.41.0.4", "success": True, "rcode": "NOERROR", "errorKind": "", "ns": ["a.nic.example", "b.nic.example"], "glueIps": []},
                                {"server": "199.9.14.201", "success": True, "rcode": "NOERROR", "errorKind": "", "ns": ["a.nic.example", "b.nic.example"], "glueIps": []},
                            ],
                        },
                    },
                    "records": [record],
                    "unique_ip_set": ["1.1.1.1"],
                }
            },
        }

    def test_unknown_domain_without_prod_baseline_uses_baseline_free_and_cleans_temp_assets(self):
        from dnsrisk.intel_scan import run_intel_scan_task_sync

        lab_domain = DnsTrustDomain.objects.create(
            domain="nobaseline.example",
            environment="lab",
            notes="intel-scan-task=stale",
        )
        DnsTrustHost.objects.create(
            domain=lab_domain,
            fqdn="www.nobaseline.example",
            baseline_status=DnsTrustHost.STATUS_TRUSTED,
            notes="intel-scan-task=stale",
        )
        task = IntelScanTask.objects.create(total_domains=1)
        row = IntelScanTaskDomain.objects.create(
            task=task,
            domain="nobaseline.example",
            fqdn="www.nobaseline.example",
            status=IntelScanTaskDomain.STATUS_PENDING,
        )

        with mock.patch("dnsrisk.intel_scan._find_prod_trusted_host", return_value=None), mock.patch(
            "netprobe.services.executors.execute_dns_probe",
            side_effect=lambda target, options, region=None, node=None: self._fake_probe_result(target, options),
        ):
            run_intel_scan_task_sync(task.id)

        task.refresh_from_db()
        row.refresh_from_db()
        self.assertEqual(task.status, IntelScanTask.STATUS_COMPLETED)
        self.assertEqual(row.status, IntelScanTaskDomain.STATUS_NORMAL)
        self.assertFalse(DnsTrustDomain.objects.filter(environment="lab", domain="nobaseline.example").exists())
        self.assertFalse(DnsTrustHost.objects.filter(domain__environment="lab", fqdn="www.nobaseline.example").exists())
        self.assertFalse(
            DnsObservationSnapshot.objects.filter(fqdn="www.nobaseline.example").exists()
        )


@override_settings(INTEL_OPEN_API_KEYS=["test-intel-key"], INTEL_OPEN_API_KEY_FILE="")
class IntelScanTaskStatusTestCase(APITestCase):
    def test_status_field_accepts_insufficient_states(self):
        field = IntelScanTaskDomain._meta.get_field("status")
        self.assertGreaterEqual(field.max_length, len(IntelScanTaskDomain.STATUS_INSUFFICIENT_BASELINE))
        choices = dict(field.choices)
        self.assertIn(IntelScanTaskDomain.STATUS_INSUFFICIENT_BASELINE, choices)
        self.assertIn(IntelScanTaskDomain.STATUS_INSUFFICIENT_EVIDENCE, choices)

        task = IntelScanTask.objects.create(total_domains=1)
        row = IntelScanTaskDomain.objects.create(
            task=task,
            domain="example.com",
            fqdn="example.com",
            status=IntelScanTaskDomain.STATUS_INSUFFICIENT_BASELINE,
        )
        row.refresh_from_db()
        self.assertEqual(row.status, IntelScanTaskDomain.STATUS_INSUFFICIENT_BASELINE)

    def test_task_results_keeps_insufficient_status(self):
        task = IntelScanTask.objects.create(total_domains=1)
        IntelScanTaskDomain.objects.create(
            task=task,
            domain="example.com",
            fqdn="example.com",
            status=IntelScanTaskDomain.STATUS_INSUFFICIENT_EVIDENCE,
        )
        self.client.credentials(HTTP_X_INTEL_KEY="test-intel-key")
        response = self.client.get("%s/%s/results" % (SCAN_TASKS_URL, task.id))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["data"]["results"][0]["status"], "insufficient_evidence")


@override_settings(INTEL_OPEN_API_KEYS=["test-intel-key"], INTEL_OPEN_API_KEY_FILE="")
class IntelMetadataTestCase(APITestCase):
    def test_metadata_requires_credentials(self):
        response = self.client.get("/api/netprobe/dns-trust/intel/meta")
        self.assertEqual(response.status_code, 401)

    def test_metadata_contains_risk_status_and_export_catalogs(self):
        self.client.credentials(HTTP_X_INTEL_KEY="test-intel-key")
        response = self.client.get("/api/netprobe/dns-trust/intel/meta")
        self.assertEqual(response.status_code, 200)
        data = response.data["data"]

        risk_codes = {item["code"] for item in data["riskTypes"]}
        self.assertEqual(
            risk_codes,
            {"unreach", "no_service", "tld_deleted", "tld_tampered", "ns_name_hijack", "ns_ip_hijack", "domain_answer_hijack"},
        )
        status_codes = {item["code"] for item in data["statuses"]}
        self.assertEqual(
            status_codes,
            {"normal", "suspicious", "insufficient_baseline", "insufficient_evidence", "error"},
        )
        for item in data["riskTypes"]:
            self.assertTrue(item["label"])
            self.assertTrue(item["shortLabel"])
            self.assertTrue(item["groupCode"])
            self.assertTrue(item["methodCode"])
        for item in data["statuses"]:
            self.assertTrue(item["label"])
            self.assertTrue(item["color"])
        self.assertIn("pending", {item["code"] for item in data["targetStatuses"]})
        self.assertIn("completed", {item["code"] for item in data["taskStatuses"]})
        self.assertIn("failed", {item["code"] for item in data["exportStatuses"]})
        self.assertEqual({item["code"] for item in data["exportFormats"]}, {"json", "ndjson", "csv"})
        self.assertTrue(data["methods"])
        self.assertTrue(data["ruleVersion"])
        filter_params = {item["param"] for item in data["verdictFilters"]}
        self.assertTrue({"environment", "riskGroup", "riskType", "status", "severity", "confidenceTier", "methodCode", "keyword", "fqdn", "updatedSince", "updatedUntil"}.issubset(filter_params))
        for item in data["verdictFilters"]:
            self.assertTrue(item["label"])
            self.assertEqual(bool(item.get("options")), item["type"] == "enum")

        post_response = self.client.post("/api/netprobe/dns-trust/intel/meta", {}, format="json")
        self.assertEqual(post_response.status_code, 200)
        self.assertEqual({item["code"] for item in post_response.data["data"]["riskTypes"]}, risk_codes)


@override_settings(INTEL_OPEN_API_KEYS=["test-intel-key"], INTEL_OPEN_API_KEY_FILE="", DNSRISK_EGRESS_VERSION="")
class IntelTldProbeTestCase(APITestCase):
    def setUp(self):
        DnsTrustTldBaseline.objects.create(
            environment="prod",
            tld="com",
            ns_names_text='["a.gtld-servers.net", "b.gtld-servers.net"]',
            glue_ips_text='["192.5.6.30", "192.33.14.30"]',
            egress_version="",
            enabled=True,
        )

    @staticmethod
    def _outcomes(servers, rcode="NOERROR", ns=None, glue=None, error_kind=""):
        ns = ns or ["a.gtld-servers.net", "b.gtld-servers.net"]
        glue = glue or ["192.5.6.30", "192.33.14.30"]
        return [
            {
                "server": server,
                "success": rcode == "NOERROR" and bool(ns),
                "rcode": rcode,
                "errorKind": error_kind,
                "ns": list(ns),
                "glueIps": list(glue),
            }
            for server in servers
        ]

    def test_probe_tld_normal(self):
        outcomes = self._outcomes(["198.41.0.4", "199.9.14.201"])
        with mock.patch("netprobe.services.executors.collect_tld_root_probe") as probe:
            probe.return_value = {
                "available": True,
                "evaluable": True,
                "serverCount": 2,
                "successCount": 2,
                "failureCount": 0,
                "observedNs": ["a.gtld-servers.net", "b.gtld-servers.net"],
                "observedGlueIps": ["192.5.6.30", "192.33.14.30"],
                "outcomes": outcomes,
            }
            payload = probe_tld_root_verdict("com")

        self.assertEqual(payload["tld"], "com")
        self.assertEqual(payload["status"], "normal")
        self.assertEqual(payload["riskTypes"], [])
        self.assertEqual([item["status"] for item in payload["results"]], ["normal", "normal"])
        self.assertEqual(len(payload["results"]), 2)

    def test_probe_tld_deleted(self):
        outcomes = self._outcomes(["198.41.0.4", "199.9.14.201"], rcode="NXDOMAIN", ns=[])
        with mock.patch("netprobe.services.executors.collect_tld_root_probe") as probe:
            probe.return_value = {
                "available": True,
                "evaluable": True,
                "serverCount": 2,
                "successCount": 0,
                "failureCount": 2,
                "observedNs": [],
                "observedGlueIps": [],
                "outcomes": outcomes,
            }
            payload = probe_tld_root_verdict("com")

        self.assertEqual(payload["status"], "suspicious")
        self.assertEqual(payload["riskTypes"], ["tld_deleted"])
        statuses = {item["riskType"]: item["status"] for item in payload["results"]}
        self.assertEqual(statuses, {"tld_deleted": "suspicious", "tld_tampered": "normal"})

    def test_probe_tld_tampered(self):
        outcomes = self._outcomes(
            ["198.41.0.4", "199.9.14.201"],
            ns=["evil.example.net"],
            glue=["203.0.113.9"],
        )
        with mock.patch("netprobe.services.executors.collect_tld_root_probe") as probe:
            probe.return_value = {
                "available": True,
                "evaluable": True,
                "serverCount": 2,
                "successCount": 2,
                "failureCount": 0,
                "observedNs": ["evil.example.net"],
                "observedGlueIps": ["203.0.113.9"],
                "outcomes": outcomes,
            }
            payload = probe_tld_root_verdict("com")

        self.assertEqual(payload["status"], "suspicious")
        self.assertEqual(payload["riskTypes"], ["tld_tampered"])
        statuses = {item["riskType"]: item["status"] for item in payload["results"]}
        self.assertEqual(statuses, {"tld_deleted": "normal", "tld_tampered": "suspicious"})

    def test_probe_tld_baseline_missing_uses_baseline_free_consensus(self):
        DnsTrustTldBaseline.objects.all().delete()
        outcomes = self._outcomes(["198.41.0.4", "199.9.14.201"])
        with mock.patch("netprobe.services.executors.collect_tld_root_probe") as probe:
            probe.return_value = {
                "available": True,
                "evaluable": True,
                "serverCount": 2,
                "successCount": 2,
                "failureCount": 0,
                "observedNs": ["a.gtld-servers.net", "b.gtld-servers.net"],
                "observedGlueIps": ["192.5.6.30", "192.33.14.30"],
                "outcomes": outcomes,
            }
            payload = probe_tld_root_verdict("com")
        self.assertEqual(payload["status"], "normal")
        self.assertEqual(payload["evaluationMode"], "baseline_free")
        self.assertTrue(all(item["status"] == "normal" for item in payload["results"]))
        self.assertEqual(payload["results"][0]["evidence"]["evaluationMode"], "baseline_free")
        self.assertEqual(payload["results"][0]["evidence"]["rootTldLayer"]["mode"], "delegation_consistent")

    def test_probe_tld_unknown_name_not_reported_as_deleted(self):
        outcomes = self._outcomes(["198.41.0.4", "199.9.14.201"], rcode="NXDOMAIN", ns=[])
        with mock.patch("netprobe.services.executors.collect_tld_root_probe") as probe:
            probe.return_value = {
                "available": True,
                "evaluable": True,
                "serverCount": 2,
                "successCount": 0,
                "failureCount": 2,
                "observedNs": [],
                "observedGlueIps": [],
                "outcomes": outcomes,
            }
            payload = probe_tld_root_verdict("rutld")
        self.assertEqual(payload["status"], "normal")
        self.assertEqual(payload["riskTypes"], [])
        layer = payload["rootTldLayer"]
        self.assertEqual(layer["mode"], "unknown_tld")
        self.assertEqual(layer["reason"], "unknown_tld_not_in_root_zone")
        self.assertEqual(layer["deletedServerCount"], 0)
        self.assertIn("不属于顶级域消失风险", payload["results"][0]["summaryMessage"])

    def test_probe_tld_api_only_returns_tld_results(self):
        outcomes = self._outcomes(["198.41.0.4", "199.9.14.201"])
        self.client.credentials(HTTP_X_INTEL_KEY="test-intel-key")
        with mock.patch("netprobe.services.executors.collect_tld_root_probe") as probe:
            probe.return_value = {
                "available": True,
                "evaluable": True,
                "serverCount": 2,
                "successCount": 2,
                "failureCount": 0,
                "observedNs": ["a.gtld-servers.net", "b.gtld-servers.net"],
                "observedGlueIps": ["192.5.6.30", "192.33.14.30"],
                "outcomes": outcomes,
            }
            response = self.client.get(
                "/api/netprobe/dns-trust/intel/tld-probe",
                {"tld": "com", "environment": "prod"},
            )
        self.assertEqual(response.status_code, 200)
        data = response.data["data"]
        self.assertEqual(data["tld"], "com")
        self.assertEqual([item["riskType"] for item in data["results"]], ["tld_deleted", "tld_tampered"])
