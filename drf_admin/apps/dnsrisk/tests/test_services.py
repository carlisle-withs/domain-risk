import json
from unittest import mock

from django.db import models
from django.test import TestCase
from django.utils import timezone

from dnsrisk import services as dnsrisk_services
from dnsrisk.models import (
    DnsBatchScanJob,
    DnsBatchScanResult,
    DnsMidtermReviewRun,
    DnsMidtermReviewRound,
    DnsMidtermReviewSample,
    DnsMidtermReviewStepRecord,
    DnsObservationMethodEvidence,
    DnsObservationRecord,
    DnsObservationSnapshot,
    DnsRiskVerdictLatest,
    DnsTrustCandidateBatch,
    DnsTrustCandidateRecord,
    DnsTrustDomain,
    DnsTrustHost,
    DnsTrustRecordBaseline,
    DnsTrustTldBaseline,
)
from dnsrisk.reporting import build_scan_job_report_context
from dnsrisk.services import (
    build_batch_scan_query_plan,
    create_trust_build_job,
    create_monitor_profile,
    create_scan_job,
    bulk_review_host_candidates,
    discover_candidate_records,
    evaluate_snapshot,
    evaluate_resolver_divergence,
    get_ownership_kpi_payload,
    import_lab_trusted_baseline,
    import_trust_manifest,
    record_dns_observation,
    review_host_candidates,
    run_due_monitor_profiles,
    run_scan_job_sync,
    run_trust_build_job_sync,
)
from dnslab.demo import (
    DEMO_DYNAMIC_RISKS,
    MIDTERM_REVIEW_NEGATIVE_CASE_COUNT,
    MIDTERM_REVIEW_POSITIVE_SAMPLE_COUNT,
    MIDTERM_REVIEW_ROUND_COUNT,
    build_midterm_review_run_payload,
    create_midterm_review_run,
    finalize_midterm_review_statistics,
    trigger_midterm_review_demo_round,
)


class DnsRiskServicesTestCase(TestCase):
    def setUp(self):
        self.domain = DnsTrustDomain.objects.create(domain="example.com", environment="prod", owner="sec")
        self.host = DnsTrustHost.objects.create(domain=self.domain, fqdn="www.example.com")
        DnsTrustRecordBaseline.objects.create(
            host=self.host,
            section=DnsTrustRecordBaseline.SECTION_ANSWER,
            rrname="www.example.com",
            rrtype="A",
            rrvalue="1.1.1.1",
            ttl_min=300,
            ttl_max=300,
        )
        DnsTrustTldBaseline.objects.create(
            environment="prod",
            tld="com",
            ns_names_text=json.dumps(["a.gtld-servers.net", "b.gtld-servers.net"]),
            glue_ips_text=json.dumps(["198.41.0.4", "199.9.14.201"]),
            enabled=True,
        )

    def test_evaluate_snapshot_marks_record_deletion(self):
        snapshot = DnsObservationSnapshot.objects.create(
            host=self.host,
            fqdn="www.example.com",
            zone_domain="example.com",
            compare_with_trust=True,
            status="failed",
            rcode="NXDOMAIN",
            error_kind="",
            flags_text=json.dumps(
                {
                    "resolutionTrace": {
                        "status": "failed",
                        "hops": [
                            {"index": 2, "role": "tld", "server": "192.5.6.30", "rcode": "NXDOMAIN", "errorKind": "dns_error"},
                            {"index": 2, "role": "tld", "server": "192.5.6.31", "rcode": "NXDOMAIN", "errorKind": "dns_error"},
                        ],
                        "errors": [],
                        "rawSummary": "tld nxdomain",
                    }
                }
            ),
        )
        evaluate_snapshot(snapshot, allowed_risks=["record_deletion"])
        verdict = DnsRiskVerdictLatest.objects.get(host=self.host, risk_type="record_deletion")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_SUSPICIOUS)
        self.assertEqual(verdict.severity, "medium")
        self.assertIn("需复核异常", verdict.summary_message)

    def test_create_midterm_review_run_prepares_formal_rounds_and_samples(self):
        run = create_midterm_review_run(requested_by=None, auto_start=False)
        self.assertEqual(run.status, DnsMidtermReviewRun.STATUS_PENDING)
        self.assertEqual(run.total_rounds, MIDTERM_REVIEW_ROUND_COUNT)
        self.assertEqual(DnsMidtermReviewRound.objects.filter(review_run=run).count(), MIDTERM_REVIEW_ROUND_COUNT)
        self.assertEqual(DnsMidtermReviewStepRecord.objects.filter(review_run=run).count(), 5)
        self.assertEqual(
            DnsMidtermReviewSample.objects.filter(review_run=run, sample_kind=DnsMidtermReviewSample.KIND_POSITIVE).count(),
            210,
        )
        self.assertEqual(
            DnsMidtermReviewSample.objects.filter(review_run=run, sample_kind=DnsMidtermReviewSample.KIND_NEGATIVE).count(),
            5,
        )
        self.assertEqual(MIDTERM_REVIEW_POSITIVE_SAMPLE_COUNT, 210)
        self.assertEqual(MIDTERM_REVIEW_NEGATIVE_CASE_COUNT, 5)
        positive_distribution = {
            item["risk_type"]: item["total"]
            for item in DnsMidtermReviewSample.objects.filter(review_run=run, sample_kind=DnsMidtermReviewSample.KIND_POSITIVE)
            .order_by()
            .values("risk_type")
            .annotate(total=models.Count("id"))
        }
        self.assertEqual(set(positive_distribution.values()), {30})
        negative_distribution = {
            item["risk_label"]: item["total"]
            for item in DnsMidtermReviewSample.objects.filter(review_run=run, sample_kind=DnsMidtermReviewSample.KIND_NEGATIVE)
            .order_by()
            .values("risk_label")
            .annotate(total=models.Count("id"))
        }
        self.assertEqual(set(negative_distribution.values()), {1})

    def test_midterm_review_round_trigger_fires_all_seven_dynamic_risks(self):
        events = mock.Mock()
        events.filter.return_value.order_by.return_value.values_list.return_value = [11, 12, 13, 14, 15, 16, 17]
        demo_run = mock.Mock(id=33, events=events)
        with mock.patch("dnslab.demo.create_demo_run", return_value={"id": 33}) as create_demo_run_mock, mock.patch(
            "dnslab.demo.get_demo_run",
            return_value=demo_run,
        ), mock.patch("dnslab.demo._fire_demo_events", return_value={"firedEventIds": [11, 12, 13, 14, 15, 16, 17]}) as fire_events, mock.patch(
            "dnslab.demo.start_demo_detection",
            return_value={"activeRun": {"id": 33}},
        ):
            payload = trigger_midterm_review_demo_round(seed="formal-r01")

        self.assertEqual(payload["runId"], 33)
        create_demo_run_mock.assert_called_once_with(seed="formal-r01", schedule_poll=False)
        events.filter.assert_called_once()
        self.assertEqual(events.filter.call_args.kwargs["risk_type__in"], DEMO_DYNAMIC_RISKS)
        fire_events.assert_called_once_with([11, 12, 13, 14, 15, 16, 17], fired_at=mock.ANY)

    def test_midterm_review_wait_uses_controlled_poll_without_background_monitor_overlap(self):
        from dnslab import demo as demo_module

        run = create_midterm_review_run(requested_by=None, auto_start=False)
        payload = {"status": "completed", "riskTimeline": [{"status": "detected"}]}
        with mock.patch("dnslab.demo.get_demo_run", return_value=mock.Mock(id=44)), mock.patch(
            "dnslab.demo.build_demo_run_payload",
            return_value=payload,
        ), mock.patch("dnslab.demo.poll_demo_run", return_value={"status": "completed"}) as poll:
            result = demo_module._wait_for_midterm_round_detection(run, 44)

        self.assertEqual(result, payload)
        poll.assert_called_once_with(44, schedule_next=False, run_monitor=False)

    def test_midterm_review_statistics_calculates_accuracy_latency_and_methods(self):
        run = create_midterm_review_run(requested_by=None, auto_start=False)
        positive_samples = list(
            DnsMidtermReviewSample.objects.filter(review_run=run, sample_kind=DnsMidtermReviewSample.KIND_POSITIVE).order_by("id")[:3]
        )
        for index, sample in enumerate(positive_samples, start=1):
            sample.outcome = DnsMidtermReviewSample.OUTCOME_TP if index < 3 else DnsMidtermReviewSample.OUTCOME_FN
            sample.detection_lag_seconds = 30 * index if sample.outcome == DnsMidtermReviewSample.OUTCOME_TP else None
            sample.method_codes_text = '["availability_baseline_validation","answer_compare"]'
            sample.save(update_fields=["outcome", "detection_lag_seconds", "method_codes_text", "update_time"])

        finalize_midterm_review_statistics(run)
        run.refresh_from_db()
        self.assertEqual(run.tp_count, 2)
        self.assertEqual(run.tn_count, 0)
        self.assertEqual(run.fn_count, 1)
        self.assertEqual(run.fp_count, 0)
        self.assertEqual(run.processed_samples, 3)
        self.assertEqual(run.accuracy_percent, 66.67)
        self.assertEqual(run.avg_detection_seconds, 45.0)
        self.assertEqual(run.method_count, 2)

    def test_midterm_review_payload_contains_test_item_conclusions(self):
        run = create_midterm_review_run(requested_by=None, auto_start=False)
        finalize_midterm_review_statistics(run)
        payload = build_midterm_review_run_payload(run.id)
        self.assertEqual(payload["statistics"]["totalSamples"], 215)
        self.assertEqual(payload["statistics"]["positiveSamples"], 210)
        self.assertEqual(payload["statistics"]["negativeSamples"], 5)
        self.assertEqual(len(payload["stepRecords"]), 5)
        self.assertEqual(len(payload["samples"]), 215)
        self.assertEqual({item["id"] for item in payload["testItems"]}, {"GN-0001", "XL-0002", "GN-0003"})
        self.assertEqual(len(payload["rounds"]), MIDTERM_REVIEW_ROUND_COUNT)
        self.assertEqual(len(payload["riskTimelinessStats"]), 7)
        self.assertEqual(len(payload["negativeCaseStats"]), 5)
        self.assertEqual(len(payload["methodModuleSummary"]), 8)
        self.assertEqual(len(payload["reviewChecklist"]), 4)
        negative_sample = next(item for item in payload["samples"] if item["sampleKind"] == DnsMidtermReviewSample.KIND_NEGATIVE)
        self.assertEqual(negative_sample["filterStatus"], DnsMidtermReviewSample.FILTER_STATUS_FILTERED)
        self.assertEqual(negative_sample["methodResults"][0]["methodCode"], "negative_filter")
        self.assertEqual(negative_sample["timelinessRecord"]["effectiveDetectionAt"], None)
        self.assertEqual(negative_sample["evidenceIds"], [])

    def test_evaluate_snapshot_ignores_soa_serial_only_drift(self):
        apex = DnsTrustHost.objects.create(domain=self.domain, fqdn="example.com")
        DnsTrustRecordBaseline.objects.create(
            host=apex,
            section=DnsTrustRecordBaseline.SECTION_ANSWER,
            rrname="example.com",
            rrtype="SOA",
            rrvalue="ns1.example.com. admin.example.com. 2026041501 300 300 300 300",
        )
        snapshot = DnsObservationSnapshot.objects.create(
            host=apex,
            fqdn="example.com",
            zone_domain="example.com",
            compare_with_trust=True,
            status="success",
            rcode="NOERROR",
            soa_mname="ns1.example.com",
            soa_serial="2026041599",
        )
        DnsObservationRecord.objects.create(
            snapshot=snapshot,
            step_index=1,
            repeat_index=1,
            query_name="example.com",
            query_type="SOA",
            transport="udp",
            server_mode="resolver",
            section="answer",
            rrname="example.com",
            rrtype="SOA",
            rrvalue="ns1.example.com. admin.example.com. 2026041599 300 300 300 300",
            ttl=300,
            value_kind="text",
        )
        evaluate_snapshot(snapshot, allowed_risks=["record_deletion"])
        verdict = DnsRiskVerdictLatest.objects.get(host=apex, risk_type="record_deletion")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_NORMAL)

    def test_evaluate_snapshot_marks_dns_rebind(self):
        snapshot = DnsObservationSnapshot.objects.create(
            host=self.host,
            fqdn="www.example.com",
            zone_domain="example.com",
            compare_with_trust=True,
            status="failed",
            rcode="NOERROR",
            unique_ip_set_text='["1.1.1.1","10.0.0.8"]',
        )
        DnsObservationRecord.objects.create(
            snapshot=snapshot,
            step_index=1,
            repeat_index=1,
            query_name="www.example.com",
            query_type="A",
            transport="udp",
            server_mode="resolver",
            section="answer",
            rrname="www.example.com",
            rrtype="A",
            rrvalue="1.1.1.1",
            ttl=10,
            value_kind="ip",
            ip_class="public",
        )
        DnsObservationRecord.objects.create(
            snapshot=snapshot,
            step_index=1,
            repeat_index=2,
            query_name="www.example.com",
            query_type="A",
            transport="udp",
            server_mode="resolver",
            section="answer",
            rrname="www.example.com",
            rrtype="A",
            rrvalue="10.0.0.8",
            ttl=5,
            value_kind="ip",
            ip_class="private",
        )
        evaluate_snapshot(snapshot)
        verdict = DnsRiskVerdictLatest.objects.get(host=self.host, risk_type="dns_rebind")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_SUSPICIOUS)

    def test_evaluate_snapshot_ignores_ns_ip_overlap_expansion(self):
        ns_host = DnsTrustHost.objects.create(domain=self.domain, fqdn="ns1.example.com")
        DnsTrustRecordBaseline.objects.create(
            host=ns_host,
            section=DnsTrustRecordBaseline.SECTION_ANSWER,
            rrname="ns1.example.com",
            rrtype="A",
            rrvalue="1.1.1.53",
        )
        snapshot = DnsObservationSnapshot.objects.create(
            host=ns_host,
            fqdn="ns1.example.com",
            zone_domain="example.com",
            compare_with_trust=True,
            status="success",
            rcode="NOERROR",
            unique_ip_set_text='["1.1.1.53","1.1.1.54"]',
        )
        for ip_value in ("1.1.1.53", "1.1.1.54"):
            DnsObservationRecord.objects.create(
                snapshot=snapshot,
                step_index=1,
                repeat_index=1,
                query_name="ns1.example.com",
                query_type="A",
                transport="udp",
                server_mode="resolver",
                section="answer",
                rrname="ns1.example.com",
                rrtype="A",
                rrvalue=ip_value,
                ttl=300,
                value_kind="ip",
                ip_class="public",
            )
        evaluate_snapshot(snapshot)
        verdict = DnsRiskVerdictLatest.objects.get(host=ns_host, risk_type="ns_ip_hijack")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_NORMAL)

    def _create_apex_with_ns_baseline(self):
        apex, _ = DnsTrustHost.objects.get_or_create(domain=self.domain, fqdn="example.com")
        DnsTrustRecordBaseline.objects.get_or_create(
            host=apex,
            section=DnsTrustRecordBaseline.SECTION_ANSWER,
            rrname="example.com",
            rrtype="NS",
            rrvalue="ns1.example.com",
        )
        ns_host, _ = DnsTrustHost.objects.get_or_create(domain=self.domain, fqdn="ns1.example.com")
        DnsTrustRecordBaseline.objects.get_or_create(
            host=ns_host,
            section=DnsTrustRecordBaseline.SECTION_ANSWER,
            rrname="ns1.example.com",
            rrtype="A",
            rrvalue="1.1.1.53",
        )
        return apex

    def _create_trace_snapshot(self, trace):
        apex = self._create_apex_with_ns_baseline()
        snapshot = DnsObservationSnapshot.objects.create(
            host=apex,
            fqdn="example.com",
            zone_domain="example.com",
            compare_with_trust=True,
            status="success",
            rcode="NOERROR",
            flags_text=json.dumps({"resolutionTrace": trace}, ensure_ascii=False),
        )
        for rrtype, value in (("NS", "ns1.example.com"), ("A", "1.1.1.53")):
            DnsObservationRecord.objects.create(
                snapshot=snapshot,
                step_index=1,
                repeat_index=1,
                query_name="example.com" if rrtype == "NS" else "ns1.example.com",
                query_type=rrtype,
                transport="udp",
                server_mode="resolver",
                section="answer" if rrtype == "NS" else "additional",
                rrname="example.com" if rrtype == "NS" else "ns1.example.com",
                rrtype=rrtype,
                rrvalue=value,
                ttl=300,
                value_kind="domain" if rrtype == "NS" else "ip",
                ip_class="public" if rrtype == "A" else "",
            )
        return snapshot

    def _create_trace_snapshot_with_ns_baseline(self, baseline_ns, terminal_ns):
        # 基线 NS 不是 ns1.example.com 的场景：单独建 apex 主机、NS 基线和只有路径追踪的快照
        apex = DnsTrustHost.objects.create(domain=self.domain, fqdn="example.com")
        for ns_name in baseline_ns:
            DnsTrustRecordBaseline.objects.create(
                host=apex,
                section=DnsTrustRecordBaseline.SECTION_ANSWER,
                rrname="example.com",
                rrtype="NS",
                rrvalue=ns_name,
            )
        return DnsObservationSnapshot.objects.create(
            host=apex,
            fqdn="example.com",
            zone_domain="example.com",
            compare_with_trust=True,
            status="success",
            rcode="NOERROR",
            flags_text=json.dumps(
                {
                    "resolutionTrace": {
                        "status": "complete",
                        "terminalNs": list(terminal_ns),
                        "terminalIps": [],
                        "errors": [],
                        "rawSummary": "status=complete",
                    }
                },
                ensure_ascii=False,
            ),
        )

    def test_resolution_trace_normal_does_not_mark_anomaly(self):
        snapshot = self._create_trace_snapshot(
            {
                "status": "complete",
                "terminalNs": ["ns1.example.com"],
                "terminalIps": ["1.1.1.53"],
                "errors": [],
                "rawSummary": "status=complete",
            }
        )
        evaluate_snapshot(snapshot, allowed_risks=["resolution_path_anomaly"])
        verdict = DnsRiskVerdictLatest.objects.get(host=snapshot.host, risk_type="resolution_path_anomaly")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_NORMAL)

    def test_resolution_trace_network_timeout_is_insufficient_not_anomaly(self):
        snapshot = self._create_trace_snapshot(
            {
                "status": "failed",
                "terminalNs": [],
                "terminalIps": [],
                "errors": [{"role": "tld", "type": "timeout", "message": "timed out"}],
                "rawSummary": "status=failed",
            }
        )
        evaluate_snapshot(snapshot, allowed_risks=["resolution_path_anomaly"])
        verdict = DnsRiskVerdictLatest.objects.get(host=snapshot.host, risk_type="resolution_path_anomaly")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_INSUFFICIENT_EVIDENCE)
        self.assertEqual(verdict.evidence["traceMismatchReasons"], [])
        self.assertTrue(verdict.evidence.get("traceInsufficient"))

    def test_resolution_trace_terminal_ns_mismatch_marks_anomaly(self):
        snapshot = self._create_trace_snapshot(
            {
                "status": "complete",
                "terminalNs": ["ns1.bad.example"],
                "terminalIps": ["1.1.1.53"],
                "errors": [],
                "rawSummary": "status=complete",
            }
        )
        evaluate_snapshot(snapshot, allowed_risks=["resolution_path_anomaly"])
        verdict = DnsRiskVerdictLatest.objects.get(host=snapshot.host, risk_type="resolution_path_anomaly")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_SUSPICIOUS)
        self.assertIn("terminal_ns_mismatch", verdict.evidence["traceMismatchReasons"])

    def test_resolution_trace_terminal_ip_mismatch_marks_anomaly(self):
        snapshot = self._create_trace_snapshot(
            {
                "status": "complete",
                "terminalNs": ["ns1.example.com"],
                "terminalIps": ["6.6.6.6"],
                "errors": [],
                "rawSummary": "status=complete",
            }
        )
        evaluate_snapshot(snapshot, allowed_risks=["resolution_path_anomaly"])
        verdict = DnsRiskVerdictLatest.objects.get(host=snapshot.host, risk_type="resolution_path_anomaly")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_SUSPICIOUS)
        self.assertIn("terminal_ip_mismatch", verdict.evidence["traceMismatchReasons"])

    def test_ns_verdicts_include_resolution_trace_supporting_method(self):
        snapshot = self._create_trace_snapshot(
            {
                "status": "complete",
                "terminalNs": ["ns1.bad.example"],
                "terminalIps": ["6.6.6.6"],
                "errors": [],
                "rawSummary": "status=complete",
            }
        )
        DnsObservationRecord.objects.filter(snapshot=snapshot, rrtype="NS").update(rrvalue="ns1.bad.example")
        DnsObservationRecord.objects.filter(snapshot=snapshot, rrtype="A").update(rrname="ns1.bad.example", rrvalue="6.6.6.6")
        evaluate_snapshot(snapshot, allowed_risks=["ns_ip_hijack", "ns_name_hijack"])
        ip_verdict = DnsRiskVerdictLatest.objects.get(host=snapshot.host, risk_type="ns_ip_hijack")
        name_verdict = DnsRiskVerdictLatest.objects.get(host=snapshot.host, risk_type="ns_name_hijack")
        self.assertEqual(ip_verdict.status, DnsRiskVerdictLatest.STATUS_SUSPICIOUS)
        self.assertEqual(name_verdict.status, DnsRiskVerdictLatest.STATUS_SUSPICIOUS)
        self.assertIn("resolution_path_analysis", ip_verdict.evidence["supportingMethodCodes"])
        self.assertIn("解析路径分析", name_verdict.evidence["supportingMethodLabels"])

    def test_reevaluated_verdict_refreshes_update_time(self):
        snapshot = DnsObservationSnapshot.objects.create(
            host=self.host,
            fqdn="www.example.com",
            zone_domain="example.com",
            compare_with_trust=True,
            status="success",
            rcode="NOERROR",
        )
        evaluate_snapshot(snapshot, allowed_risks=["record_deletion"])
        verdict = DnsRiskVerdictLatest.objects.get(host=self.host, risk_type="record_deletion")
        stale = timezone.now() - timezone.timedelta(days=30)
        DnsRiskVerdictLatest.objects.filter(pk=verdict.pk).update(update_time=stale)

        evaluate_snapshot(snapshot, allowed_risks=["record_deletion"])

        verdict.refresh_from_db()
        self.assertGreater(verdict.update_time, stale + timezone.timedelta(days=29))
        self.assertEqual(verdict.update_time, verdict.detected_at)

    def test_resolution_trace_ignores_timeout_recovered_by_next_server(self):
        snapshot = self._create_trace_snapshot(
            {
                "status": "complete",
                "terminalNs": ["ns1.example.com"],
                "terminalIps": ["1.1.1.53"],
                "errors": [{"hop": 1, "role": "root", "server": "198.41.0.4", "type": "timeout", "message": "TIMEOUT"}],
                "hops": [
                    {"index": 1, "role": "root", "server": "198.41.0.4", "rcode": "TIMEOUT", "errorKind": "timeout"},
                    {"index": 1, "role": "root", "server": "199.9.14.201", "rcode": "NOERROR", "errorKind": ""},
                    {"index": 3, "role": "auth", "server": "1.1.1.53", "rcode": "NOERROR", "errorKind": "", "ns": ["ns1.example.com"], "flags": {"aa": True}},
                ],
                "rawSummary": "status=complete",
            }
        )
        evaluate_snapshot(snapshot, allowed_risks=["resolution_path_anomaly"])
        verdict = DnsRiskVerdictLatest.objects.get(host=snapshot.host, risk_type="resolution_path_anomaly")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_NORMAL)
        self.assertEqual(verdict.evidence["traceMismatchReasons"], [])

    def test_resolution_trace_whole_hop_timeout_is_insufficient_not_anomaly(self):
        snapshot = self._create_trace_snapshot(
            {
                "status": "failed",
                "terminalNs": [],
                "terminalIps": [],
                "errors": [
                    {"hop": 1, "role": "root", "server": "198.41.0.4", "type": "timeout", "message": "TIMEOUT"},
                    {"hop": 1, "role": "root", "server": "199.9.14.201", "type": "timeout", "message": "TIMEOUT"},
                ],
                "hops": [
                    {"index": 1, "role": "root", "server": "198.41.0.4", "rcode": "TIMEOUT", "errorKind": "timeout"},
                    {"index": 1, "role": "root", "server": "199.9.14.201", "rcode": "TIMEOUT", "errorKind": "timeout"},
                ],
                "rawSummary": "status=failed",
            }
        )
        evaluate_snapshot(snapshot, allowed_risks=["resolution_path_anomaly"])
        verdict = DnsRiskVerdictLatest.objects.get(host=snapshot.host, risk_type="resolution_path_anomaly")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_INSUFFICIENT_EVIDENCE)
        self.assertEqual(verdict.evidence["traceMismatchReasons"], [])
        self.assertTrue(verdict.evidence.get("traceInsufficient"))

    def test_resolution_trace_terminal_ns_prefers_authoritative_ns(self):
        snapshot = self._create_trace_snapshot(
            {
                "status": "complete",
                "terminalNs": ["ns1.other.example"],
                "terminalIps": ["1.1.1.53"],
                "errors": [],
                "hops": [{"index": 3, "role": "auth", "server": "1.1.1.53", "rcode": "NOERROR", "errorKind": "", "ns": ["ns1.example.com"], "flags": {"aa": True}}],
                "rawSummary": "status=complete",
            }
        )
        evaluate_snapshot(snapshot, allowed_risks=["resolution_path_anomaly"])
        verdict = DnsRiskVerdictLatest.objects.get(host=snapshot.host, risk_type="resolution_path_anomaly")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_NORMAL)
        self.assertEqual(verdict.evidence["terminalNs"], ["ns1.example.com"])

    def test_resolution_trace_terminal_ns_falls_back_to_referral_without_authority_ns(self):
        snapshot = self._create_trace_snapshot(
            {
                "status": "complete",
                "terminalNs": ["ns1.other.example"],
                "terminalIps": ["1.1.1.53"],
                "errors": [],
                "hops": [{"index": 3, "role": "auth", "server": "1.1.1.53", "rcode": "NOERROR", "errorKind": "", "ns": [], "flags": {"aa": True}}],
                "rawSummary": "status=complete",
            }
        )
        evaluate_snapshot(snapshot, allowed_risks=["resolution_path_anomaly"])
        verdict = DnsRiskVerdictLatest.objects.get(host=snapshot.host, risk_type="resolution_path_anomaly")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_SUSPICIOUS)
        self.assertIn("terminal_ns_mismatch", verdict.evidence["traceMismatchReasons"])

    def test_resolution_trace_terminal_ns_subset_of_baseline_is_not_mismatch(self):
        # 权威应答只列出基线里的一部分 NS（隐藏主服务器、应答裁剪）很常见，有交集就不算不匹配
        snapshot = self._create_trace_snapshot_with_ns_baseline(["ns1.example.com", "ns2.example.com"], ["ns1.example.com"])
        evaluate_snapshot(snapshot, allowed_risks=["resolution_path_anomaly"])
        verdict = DnsRiskVerdictLatest.objects.get(host=snapshot.host, risk_type="resolution_path_anomaly")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_NORMAL)
        self.assertEqual(verdict.evidence["traceMismatchReasons"], [])

    def test_resolution_trace_terminal_ns_same_provider_is_not_mismatch(self):
        # 第三方服务商按套餐/节点分配的 NS 主机名会变（a1 -> a12），服务商没换就不算不匹配
        snapshot = self._create_trace_snapshot_with_ns_baseline(
            ["a1.share-dns.com", "b1.share-dns.net"], ["a12.share-dns.com", "b12.share-dns.net"]
        )
        evaluate_snapshot(snapshot, allowed_risks=["resolution_path_anomaly"])
        verdict = DnsRiskVerdictLatest.objects.get(host=snapshot.host, risk_type="resolution_path_anomaly")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_NORMAL)
        self.assertEqual(verdict.evidence["traceMismatchReasons"], [])

    def test_resolution_trace_terminal_ns_provider_tier_change_is_not_mismatch(self):
        snapshot = self._create_trace_snapshot_with_ns_baseline(["ns1.alidns.com", "ns2.alidns.com"], ["vip1.alidns.com", "vip2.alidns.com"])
        evaluate_snapshot(snapshot, allowed_risks=["resolution_path_anomaly"])
        verdict = DnsRiskVerdictLatest.objects.get(host=snapshot.host, risk_type="resolution_path_anomaly")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_NORMAL)

    def test_resolution_trace_terminal_ns_other_provider_is_mismatch(self):
        snapshot = self._create_trace_snapshot_with_ns_baseline(
            ["dns3.hichina.com", "dns4.hichina.com"], ["a12.share-dns.com", "b12.share-dns.net"]
        )
        evaluate_snapshot(snapshot, allowed_risks=["resolution_path_anomaly"])
        verdict = DnsRiskVerdictLatest.objects.get(host=snapshot.host, risk_type="resolution_path_anomaly")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_SUSPICIOUS)
        self.assertIn("terminal_ns_mismatch", verdict.evidence["traceMismatchReasons"])

    def test_resolution_trace_terminal_ns_renamed_inside_asset_zone_is_mismatch(self):
        # 域名自己的 NS 在域内改名只有域名所有者做得到，不享受服务商豁免
        snapshot = self._create_trace_snapshot_with_ns_baseline(["ns1.example.com", "ns2.example.com"], ["ns5.example.com", "ns6.example.com"])
        evaluate_snapshot(snapshot, allowed_risks=["resolution_path_anomaly"])
        verdict = DnsRiskVerdictLatest.objects.get(host=snapshot.host, risk_type="resolution_path_anomaly")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_SUSPICIOUS)
        self.assertIn("terminal_ns_mismatch", verdict.evidence["traceMismatchReasons"])

    def _add_method_evidence(self, snapshot, method_code, metrics, evidence=None, status="success", target_ip="1.1.1.53"):
        return DnsObservationMethodEvidence.objects.create(
            snapshot=snapshot,
            scan_job=snapshot.scan_job,
            host=snapshot.host,
            method_code=method_code,
            target_kind="authority",
            target_name="ns1.example.com",
            target_ip=target_ip,
            status=status,
            summary_message="%s summary" % method_code,
            metrics_text=json.dumps(metrics, ensure_ascii=False),
            evidence_text=json.dumps(evidence or {}, ensure_ascii=False),
            raw_output_text="raw",
        )

    def _mark_normal_method_baseline(self, snapshot, risk_type):
        DnsBatchScanJob.objects.get_or_create(
            id=9000 + snapshot.id,
            defaults={
                "environment": self.domain.environment,
                "resolver_ip": "8.8.8.8",
                "timeout_seconds": 3,
                "concurrency": 1,
            },
        )
        job = DnsBatchScanJob.objects.get(id=9000 + snapshot.id)
        DnsBatchScanResult.objects.create(
            job=job,
            domain=snapshot.host.domain,
            host=snapshot.host,
            snapshot=snapshot,
            status=DnsRiskVerdictLatest.STATUS_NORMAL,
            severity="medium",
            summary_message="normal",
            risk_types_text="[]",
            evidence_text="{}",
        )

    def test_latency_distribution_insufficient_baseline_does_not_mark_anomaly(self):
        snapshot = self._create_trace_snapshot({"status": "complete", "terminalNs": ["ns1.example.com"], "terminalIps": ["1.1.1.53"], "errors": []})
        self._add_method_evidence(
            snapshot,
            "latency_distribution_analysis",
            {"sampleCount": 5, "successCount": 5, "timeoutCount": 0, "avgMs": 200, "p95Ms": 250},
        )
        evaluate_snapshot(snapshot, allowed_risks=["latency_distribution_anomaly"])
        verdict = DnsRiskVerdictLatest.objects.get(host=snapshot.host, risk_type="latency_distribution_anomaly")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_INSUFFICIENT_BASELINE)
        self.assertEqual(verdict.evidence["baselineStatus"], "insufficient")

    def test_latency_distribution_baseline_regression_marks_anomaly(self):
        current = self._create_trace_snapshot({"status": "complete", "terminalNs": ["ns1.example.com"], "terminalIps": ["1.1.1.53"], "errors": []})
        for avg_ms, p95_ms in ((40, 50), (42, 53), (39, 51)):
            historical = self._create_trace_snapshot({"status": "complete", "terminalNs": ["ns1.example.com"], "terminalIps": ["1.1.1.53"], "errors": []})
            self._add_method_evidence(historical, "latency_distribution_analysis", {"sampleCount": 5, "successCount": 5, "timeoutCount": 0, "avgMs": avg_ms, "p95Ms": p95_ms})
            self._mark_normal_method_baseline(historical, "latency_distribution_anomaly")
        self._add_method_evidence(current, "latency_distribution_analysis", {"sampleCount": 5, "successCount": 5, "timeoutCount": 0, "avgMs": 160, "p95Ms": 220})
        evaluate_snapshot(current, allowed_risks=["latency_distribution_anomaly"])
        verdict = DnsRiskVerdictLatest.objects.get(host=current.host, risk_type="latency_distribution_anomaly")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_SUSPICIOUS)
        self.assertIn("p95_latency_regression", verdict.evidence["anomalyReasons"])
        self.assertEqual(dnsrisk_services._serialize_verdict_summary(verdict)["methodLabel"], "延迟分布分析")

    def test_route_path_baseline_regression_marks_anomaly(self):
        current = self._create_trace_snapshot({"status": "complete", "terminalNs": ["ns1.example.com"], "terminalIps": ["1.1.1.53"], "errors": []})
        baseline_hops = [{"hop": 1, "address": "10.0.0.1"}, {"hop": 2, "address": "1.1.1.53"}]
        for _ in range(3):
            historical = self._create_trace_snapshot({"status": "complete", "terminalNs": ["ns1.example.com"], "terminalIps": ["1.1.1.53"], "errors": []})
            self._add_method_evidence(historical, "route_path_analysis", {"destinationReached": True, "hopCount": 2, "avgLatencyMs": 40}, {"hops": baseline_hops})
            self._mark_normal_method_baseline(historical, "route_path_anomaly")
        self._add_method_evidence(
            current,
            "route_path_analysis",
            {"destinationReached": False, "hopCount": 9, "avgLatencyMs": 180},
            {"hops": [{"hop": 1, "address": "172.16.0.1"}, {"hop": 9, "address": "172.16.0.9"}]},
        )
        evaluate_snapshot(current, allowed_risks=["route_path_anomaly"])
        verdict = DnsRiskVerdictLatest.objects.get(host=current.host, risk_type="route_path_anomaly")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_SUSPICIOUS)
        self.assertIn("authority_route_unreached", verdict.evidence["anomalyReasons"])
        self.assertEqual(dnsrisk_services._serialize_verdict_summary(verdict)["methodLabel"], "路由路径分析")

    def test_failed_method_collection_does_not_mark_without_baseline(self):
        snapshot = self._create_trace_snapshot({"status": "complete", "terminalNs": ["ns1.example.com"], "terminalIps": ["1.1.1.53"], "errors": []})
        self._add_method_evidence(
            snapshot,
            "route_path_analysis",
            {},
            {"errorCode": "mtr_missing", "errorMessage": "missing", "hops": []},
            status="failed",
        )
        evaluate_snapshot(snapshot, allowed_risks=["route_path_anomaly"])
        verdict = DnsRiskVerdictLatest.objects.get(host=snapshot.host, risk_type="route_path_anomaly")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_INSUFFICIENT_EVIDENCE)
        self.assertEqual(verdict.evidence["collectionStatus"], "failed")

    def test_failed_route_collection_does_not_mark_with_ready_baseline(self):
        current = self._create_trace_snapshot({"status": "complete", "terminalNs": ["ns1.example.com"], "terminalIps": ["1.1.1.53"], "errors": []})
        baseline_hops = [{"hop": 1, "address": "10.0.0.1"}, {"hop": 2, "address": "1.1.1.53"}]
        for _ in range(3):
            historical = self._create_trace_snapshot({"status": "complete", "terminalNs": ["ns1.example.com"], "terminalIps": ["1.1.1.53"], "errors": []})
            self._add_method_evidence(historical, "route_path_analysis", {"destinationReached": True, "hopCount": 2, "avgLatencyMs": 40}, {"hops": baseline_hops})
            self._mark_normal_method_baseline(historical, "route_path_anomaly")
        self._add_method_evidence(
            current,
            "route_path_analysis",
            {},
            {"errorCode": "traceroute_timeout", "errorMessage": "timeout", "hops": []},
            status="failed",
        )
        evaluate_snapshot(current, allowed_risks=["route_path_anomaly"])
        verdict = DnsRiskVerdictLatest.objects.get(host=current.host, risk_type="route_path_anomaly")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_INSUFFICIENT_EVIDENCE)
        self.assertEqual(verdict.evidence["collectionStatus"], "failed")
        self.assertEqual(verdict.evidence["baselineStatus"], "ready")

    def test_evaluate_resolver_divergence_marks_suspicious(self):
        snapshot = record_dns_observation(
            None,
            {
                "fqdn": "www.example.com",
                "zone_domain": "example.com",
                "resolver_ip": "223.5.5.5",
                "compare_with_trust": True,
                "status": "success",
                "rcode": "NOERROR",
                "query_plan": [],
                "flags": {},
                "ns_name_list": [],
                "ns_glue_ip_list": [],
                "unique_ip_set": ["1.1.1.1"],
                "records": [
                    {
                        "step_index": 1,
                        "repeat_index": 1,
                        "query_name": "www.example.com",
                        "query_type": "A",
                        "transport": "udp",
                        "server_mode": "resolver",
                        "section": "answer",
                        "rrname": "www.example.com",
                        "rrtype": "A",
                        "rrvalue": "1.1.1.1",
                        "ttl": 300,
                        "value_kind": "ip",
                        "ip_class": "public",
                        "raw_line": "www.example.com 300 IN A 1.1.1.1",
                    }
                ],
            },
            allowed_risks=["resolver_divergence"],
        )
        with mock.patch(
            "dnsrisk.services._probe_resolver_consensus",
            return_value={
                "resolverCount": 3,
                "divergence": True,
                "signatures": {
                    "223.5.5.5": {"www.example.com/A": {"rcode": "NOERROR", "recordType": "A", "values": ["A:1.1.1.1"]}},
                    "119.29.29.29": {"www.example.com/A": {"rcode": "NOERROR", "recordType": "A", "values": ["A:10.0.0.8"]}},
                    "180.76.76.76": {"www.example.com/A": {"rcode": "NOERROR", "recordType": "A", "values": ["A:1.1.1.1"]}},
                },
                "errors": [],
            },
        ):
            evaluate_resolver_divergence(snapshot, resolver_pool=["223.5.5.5", "119.29.29.29", "180.76.76.76"])
        verdict = DnsRiskVerdictLatest.objects.get(host=self.host, risk_type="resolver_divergence")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_SUSPICIOUS)

    def test_evaluate_resolver_divergence_ignores_public_a_pool_variance(self):
        snapshot = record_dns_observation(
            None,
            {
                "fqdn": "www.example.com",
                "zone_domain": "example.com",
                "resolver_ip": "223.5.5.5",
                "compare_with_trust": True,
                "status": "success",
                "rcode": "NOERROR",
                "query_plan": [],
                "flags": {},
                "ns_name_list": [],
                "ns_glue_ip_list": [],
                "unique_ip_set": ["1.1.1.1", "1.1.1.2"],
                "records": [],
            },
            allowed_risks=["resolver_divergence"],
        )
        with mock.patch(
            "dnsrisk.services._probe_resolver_consensus",
            return_value={
                "resolverCount": 3,
                "divergence": True,
                "signatures": {
                    "223.5.5.5": {"www.example.com/A": {"rcode": "NOERROR", "recordType": "A", "values": ["A:1.1.1.1", "A:1.1.1.2"]}},
                    "119.29.29.29": {"www.example.com/A": {"rcode": "NOERROR", "recordType": "A", "values": ["A:1.1.1.1"]}},
                    "180.76.76.76": {"www.example.com/A": {"rcode": "NOERROR", "recordType": "A", "values": ["A:1.1.1.2"]}},
                },
                "errors": [],
            },
        ):
            evaluate_resolver_divergence(snapshot, resolver_pool=["223.5.5.5", "119.29.29.29", "180.76.76.76"])
        verdict = DnsRiskVerdictLatest.objects.get(host=self.host, risk_type="resolver_divergence")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_NORMAL)

    def test_evaluate_resolver_divergence_ignores_cname_flattening_variance(self):
        snapshot = record_dns_observation(
            None,
            {
                "fqdn": "www.example.com",
                "zone_domain": "example.com",
                "resolver_ip": "223.5.5.5",
                "compare_with_trust": True,
                "status": "success",
                "rcode": "NOERROR",
                "query_plan": [],
                "flags": {},
                "ns_name_list": [],
                "ns_glue_ip_list": [],
                "unique_ip_set": ["1.1.1.1"],
                "records": [],
            },
            allowed_risks=["resolver_divergence"],
        )
        with mock.patch(
            "dnsrisk.services._probe_resolver_consensus",
            return_value={
                "resolverCount": 3,
                "divergence": True,
                "signatures": {
                    "223.5.5.5": {"www.example.com/A": {"rcode": "NOERROR", "recordType": "A", "values": ["CNAME:edge.example.net"]}},
                    "119.29.29.29": {"www.example.com/A": {"rcode": "NOERROR", "recordType": "A", "values": ["A:1.1.1.1"]}},
                    "180.76.76.76": {"www.example.com/A": {"rcode": "NOERROR", "recordType": "A", "values": ["CNAME:edge.example.net"]}},
                },
                "errors": [],
            },
        ):
            evaluate_resolver_divergence(snapshot, resolver_pool=["223.5.5.5", "119.29.29.29", "180.76.76.76"])
        verdict = DnsRiskVerdictLatest.objects.get(host=self.host, risk_type="resolver_divergence")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_NORMAL)

    def test_import_lab_baseline_skips_manual_host(self):
        lab_domain = DnsTrustDomain.objects.create(domain="normal-0001.test", environment="lab", owner="user")
        DnsTrustHost.objects.create(
            domain=lab_domain,
            fqdn="www.normal-0001.test",
            baseline_source=DnsTrustHost.SOURCE_MANUAL,
        )

        def fake_run_query(name, record_type, transport, server_mode, edns, dnssec):
            if record_type == "NS":
                return {
                    "answer": ["normal-0001.test. 300 IN NS ns1.normal-0001.test."],
                    "authority": [],
                    "additional": ["ns1.normal-0001.test. 300 IN A 8.8.8.8"],
                }
            return {
                "answer": ["www.normal-0001.test. 300 IN A 8.8.8.8"],
                "authority": [],
                "additional": [],
            }

        with self.settings():
            from unittest import mock

            with mock.patch("dnslab.services.load_state", return_value={"dynamic_states": {}, "scale": "dev"}), mock.patch(
                "dnslab.services.is_running", return_value=True
            ), mock.patch(
                "dnslab.services.get_meta_payload",
                return_value={"scenarios": [{"code": "normal", "sampleTargets": ["www.normal-0001.test"]}]},
            ), mock.patch("dnslab.services.run_query", side_effect=fake_run_query):
                payload = import_lab_trusted_baseline()

        self.assertEqual(payload["importedHostCount"], 0)
        self.assertIn("www.normal-0001.test", payload["skippedHosts"])

    def test_import_manifest_creates_batch_and_auto_apex(self):
        payload = import_trust_manifest(
            manifest_text=json.dumps(
                {
                    "domains": [
                        {
                            "domain": "demo.example.com.cn",
                            "owner": "sec",
                            "environment": "prod",
                            "key_hosts": [{"fqdn": "www.demo.example.com.cn"}],
                        }
                    ]
                },
                ensure_ascii=False,
            ),
            format_code="json",
            source_label="unit-test",
        )
        self.assertEqual(payload["domainCount"], 1)
        self.assertEqual(payload["hostCount"], 2)
        batch = DnsTrustCandidateBatch.objects.get(id=payload["batchId"])
        self.assertEqual(batch.source_type, DnsTrustCandidateBatch.SOURCE_MANIFEST)
        self.assertTrue(DnsTrustHost.objects.filter(fqdn="demo.example.com.cn", domain__domain="demo.example.com.cn").exists())
        self.assertTrue(DnsTrustHost.objects.filter(fqdn="www.demo.example.com.cn", domain__domain="demo.example.com.cn").exists())

    def test_discover_candidates_creates_records_and_ns_host(self):
        apex = DnsTrustHost.objects.create(domain=self.domain, fqdn="example.com", baseline_status=DnsTrustHost.STATUS_DRAFT)

        def fake_execute_dns_probe(target, options, region=None, node=None):
            query_plan = options["query_plan"]
            records = []
            step_outcomes = []
            for step_index, step in enumerate(query_plan, start=1):
                query_name = step["query_name"]
                answer_lines = []
                additional_lines = []
                if step.get("random_label"):
                    query_name = "np-unit.%s" % query_name
                elif step["record_type"] == "NS":
                    answer_lines = ["example.com. 300 IN NS ns1.example.com."]
                    additional_lines = ["ns1.example.com. 300 IN A 1.1.1.53"]
                elif step["record_type"] == "SOA":
                    answer_lines = ["example.com. 300 IN SOA ns1.example.com. admin.example.com. 2026041501 300 300 300 300"]
                elif step["record_type"] == "AXFR":
                    step_outcomes.append(
                        {
                            "step_index": step_index,
                            "repeat_index": 1,
                            "query_name": query_name,
                            "record_type": step["record_type"],
                            "transport": step["transport"],
                            "server_mode": step["server_mode"],
                            "rcode": "AXFRERROR",
                            "success": False,
                            "error_kind": "dns_error",
                            "error_message": "authoritative no answer",
                        }
                    )
                    continue
                elif target == "ns1.example.com":
                    answer_lines = ["ns1.example.com. 300 IN A 1.1.1.53"]
                else:
                    answer_lines = ["%s. 300 IN A 1.1.1.1" % query_name.rstrip(".")]

                for section_name, lines in (("answer", answer_lines), ("additional", additional_lines)):
                    for line in lines:
                        parts = line.split()
                        records.append(
                            {
                                "step_index": step_index,
                                "repeat_index": 1,
                                "query_name": query_name,
                                "query_type": step["record_type"],
                                "transport": step["transport"],
                                "server_mode": step["server_mode"],
                                "section": section_name,
                                "rrname": parts[0].rstrip(".").lower(),
                                "rrtype": parts[3],
                                "rrvalue": parts[4].rstrip("."),
                                "ttl": int(parts[1]),
                                "value_kind": "ip" if parts[3] in {"A", "AAAA"} else "domain",
                                "ip_class": "public" if parts[3] in {"A", "AAAA"} else "",
                                "raw_line": line,
                            }
                        )
                step_outcomes.append(
                    {
                        "step_index": step_index,
                        "repeat_index": 1,
                        "query_name": query_name,
                        "record_type": step["record_type"],
                        "transport": step["transport"],
                        "server_mode": step["server_mode"],
                        "rcode": "NOERROR",
                        "success": bool(answer_lines),
                        "error_kind": "",
                        "error_message": "",
                    }
                )
            return {
                "success": True,
                "status": "success",
                "resolved_target": target,
                "latency_ms": 12.5,
                "error_code": "",
                "error_message": "",
                "raw_payload": {"query_plan": query_plan},
                "detail": {
                    "observation_payload": {
                        "fqdn": target,
                        "zone_domain": "example.com",
                        "resolver_ip": options["resolver"],
                        "server_mode": "resolver",
                        "compare_with_trust": False,
                        "status": "success",
                        "summary_message": "ok",
                        "latency_ms": 12.5,
                        "rcode": "NOERROR",
                        "error_code": "",
                        "error_kind": "",
                        "query_plan": query_plan,
                        "raw_output": "",
                        "flags": {},
                        "ns_name_list": ["ns1.example.com"] if target == "example.com" else [],
                        "ns_glue_ip_list": ["1.1.1.53"] if target == "example.com" else [],
                        "unique_ip_set": ["1.1.1.1"],
                        "soa_mname": "ns1.example.com",
                        "soa_serial": "2026041501",
                        "random_label": "np-unit" if target == "example.com" else "",
                        "wildcard_hit": False,
                        "axfr_success": False,
                        "axfr_record_count": 0,
                        "axfr_zone_hash": "",
                        "step_outcomes": step_outcomes,
                        "records": records,
                    }
                },
            }

        with mock.patch("netprobe.services.executors.execute_dns_probe", side_effect=fake_execute_dns_probe):
            payload = discover_candidate_records(environment="prod", host_ids=[apex.id], resolver="8.8.8.8", timeout=1)

        self.assertGreater(payload["candidateCount"], 0)
        self.assertTrue(DnsTrustHost.objects.filter(domain=self.domain, fqdn="ns1.example.com").exists())
        self.assertTrue(DnsTrustCandidateRecord.objects.filter(batch_id=payload["batchId"], host__fqdn="example.com").exists())

    def test_discover_candidates_ignores_single_step_errors(self):
        apex = DnsTrustHost.objects.create(domain=self.domain, fqdn="example.com", baseline_status=DnsTrustHost.STATUS_DRAFT)

        def fake_execute_dns_probe(target, options, region=None, node=None):
            query_plan = options["query_plan"]
            records = []
            step_outcomes = []
            for step_index, step in enumerate(query_plan, start=1):
                query_name = step["query_name"]
                if step.get("random_label"):
                    query_name = "np-unit.%s" % query_name
                if step["record_type"] == "AXFR":
                    step_outcomes.append(
                        {
                            "step_index": step_index,
                            "repeat_index": 1,
                            "query_name": query_name,
                            "record_type": step["record_type"],
                            "transport": step["transport"],
                            "server_mode": step["server_mode"],
                            "rcode": "AXFRERROR",
                            "success": False,
                            "error_kind": "dns_error",
                            "error_message": "authoritative no answer",
                        }
                    )
                    continue
                answer_lines = ["%s. 300 IN A 1.1.1.1" % query_name.rstrip(".")] if step["record_type"] in {"A", "AAAA"} else []
                for line in answer_lines:
                    parts = line.split()
                    records.append(
                        {
                            "step_index": step_index,
                            "repeat_index": 1,
                            "query_name": query_name,
                            "query_type": step["record_type"],
                            "transport": step["transport"],
                            "server_mode": step["server_mode"],
                            "section": "answer",
                            "rrname": parts[0].rstrip(".").lower(),
                            "rrtype": parts[3],
                            "rrvalue": parts[4].rstrip("."),
                            "ttl": int(parts[1]),
                            "value_kind": "ip",
                            "ip_class": "public",
                            "raw_line": line,
                        }
                    )
                step_outcomes.append(
                    {
                        "step_index": step_index,
                        "repeat_index": 1,
                        "query_name": query_name,
                        "record_type": step["record_type"],
                        "transport": step["transport"],
                        "server_mode": step["server_mode"],
                        "rcode": "NOERROR",
                        "success": bool(answer_lines),
                        "error_kind": "",
                        "error_message": "",
                    }
                )
            return {
                "success": True,
                "status": "success",
                "resolved_target": target,
                "latency_ms": 8.0,
                "error_code": "",
                "error_message": "",
                "raw_payload": {"query_plan": query_plan},
                "detail": {
                    "observation_payload": {
                        "fqdn": target,
                        "zone_domain": "example.com",
                        "resolver_ip": options["resolver"],
                        "server_mode": "resolver",
                        "compare_with_trust": False,
                        "status": "success",
                        "summary_message": "ok",
                        "latency_ms": 8.0,
                        "rcode": "NOERROR",
                        "error_code": "",
                        "error_kind": "",
                        "query_plan": query_plan,
                        "raw_output": "",
                        "flags": {},
                        "ns_name_list": [],
                        "ns_glue_ip_list": [],
                        "unique_ip_set": ["1.1.1.1"],
                        "soa_mname": "",
                        "soa_serial": "",
                        "random_label": "np-unit",
                        "wildcard_hit": False,
                        "axfr_success": False,
                        "axfr_record_count": 0,
                        "axfr_zone_hash": "",
                        "step_outcomes": step_outcomes,
                        "records": records,
                    }
                },
            }

        with mock.patch("netprobe.services.executors.execute_dns_probe", side_effect=fake_execute_dns_probe):
            payload = discover_candidate_records(environment="prod", host_ids=[apex.id], resolver="8.8.8.8", timeout=1)

        batch = DnsTrustCandidateBatch.objects.get(id=payload["batchId"])
        self.assertIn("errors", batch.meta["hostSummaries"]["example.com"])
        self.assertTrue(DnsTrustCandidateRecord.objects.filter(batch=batch, host=apex).exists())

    def test_run_trust_build_job_sync_uses_live_chunk_progress_and_effective_chunk_size(self):
        manifest_payload = {
            "domains": [
                {"domain": "chunk1.example.com", "environment": "prod", "key_hosts": [{"fqdn": "chunk1.example.com"}]},
                {"domain": "chunk2.example.com", "environment": "prod", "key_hosts": [{"fqdn": "chunk2.example.com"}]},
                {"domain": "chunk3.example.com", "environment": "prod", "key_hosts": [{"fqdn": "chunk3.example.com"}]},
                {"domain": "chunk4.example.com", "environment": "prod", "key_hosts": [{"fqdn": "chunk4.example.com"}]},
            ],
            "stats": {"domainCount": 4, "inputHostCount": 4},
        }

        with self.settings(DNSRISK_TRUST_BUILD_EFFECTIVE_CHUNK_SIZE=8):
            with mock.patch("dnsrisk.services.build_trust_manifest_from_file", return_value=manifest_payload):
                job = create_trust_build_job(
                    input_path="china_top_30000_domains.txt",
                    environment="prod",
                    chunk_size=4,
                    auto_start=False,
                )
        self.assertEqual(job.total_chunks, 1)

        chunk_payloads = {
            1: {"chunkIndex": 1, "importedDomains": 2, "importedHosts": 3, "discoveredHosts": 3, "candidateRecords": 5, "approvedHosts": 2},
            2: {"chunkIndex": 2, "importedDomains": 2, "importedHosts": 4, "discoveredHosts": 4, "candidateRecords": 7, "approvedHosts": 3},
        }
        running_totals = {
            "importedDomains": 0,
            "importedHosts": 0,
            "discoveredHosts": 0,
            "candidateRecords": 0,
            "approvedHosts": 0,
        }

        def fake_run_chunk(job_id, domain_chunk, chunk_index):
            payload = chunk_payloads[chunk_index]
            for field in running_totals:
                running_totals[field] += int(payload[field])
            job.__class__.objects.filter(pk=job_id).update(
                processed_chunks=chunk_index,
                current_chunk=chunk_index,
                imported_domains=running_totals["importedDomains"],
                imported_hosts=running_totals["importedHosts"],
                discovered_hosts=running_totals["discoveredHosts"],
                candidate_records=running_totals["candidateRecords"],
                approved_hosts=running_totals["approvedHosts"],
                summary_message="已完成 %s/%s 个分片" % (chunk_index, 2),
            )
            return payload

        with self.settings(DNSRISK_TRUST_BUILD_EFFECTIVE_CHUNK_SIZE=2):
            with mock.patch("dnsrisk.services.build_trust_manifest_from_file", return_value=manifest_payload), mock.patch(
                "dnsrisk.services._run_trust_build_chunk",
                side_effect=fake_run_chunk,
            ), mock.patch("dnsrisk.services.get_dnsrisk_trust_build_max_workers", return_value=1):
                run_trust_build_job_sync(job.id)

        job.refresh_from_db()
        self.assertEqual(job.status, "completed")
        self.assertEqual(job.total_chunks, 2)
        self.assertEqual(job.processed_chunks, 2)
        self.assertEqual(job.imported_domains, 4)
        self.assertEqual(job.imported_hosts, 7)
        self.assertEqual(job.discovered_hosts, 7)
        self.assertEqual(job.candidate_records, 12)
        self.assertEqual(job.approved_hosts, 5)

    def test_review_host_candidates_promotes_baseline(self):
        batch = DnsTrustCandidateBatch.objects.create(
            source_type=DnsTrustCandidateBatch.SOURCE_DISCOVERY,
            source_label="unit",
            environment="prod",
        )
        DnsTrustCandidateRecord.objects.create(
            batch=batch,
            host=self.host,
            section="answer",
            rrname="www.example.com",
            rrtype="A",
            rrvalue="2.2.2.2",
            ttl_min=60,
            ttl_max=60,
        )
        payload = review_host_candidates(host_id=self.host.id, batch_id=batch.id, approve=True, review_note="ok")
        self.assertTrue(payload["approved"])
        self.host.refresh_from_db()
        batch.refresh_from_db()
        self.assertEqual(self.host.baseline_status, DnsTrustHost.STATUS_TRUSTED)
        self.assertEqual(batch.status, DnsTrustCandidateBatch.STATUS_APPROVED)
        self.assertTrue(DnsTrustRecordBaseline.objects.filter(host=self.host, rrvalue="2.2.2.2").exists())

    def test_bulk_review_host_candidates_promotes_multiple_hosts(self):
        second_host = DnsTrustHost.objects.create(domain=self.domain, fqdn="api.example.com", baseline_status=DnsTrustHost.STATUS_DRAFT)
        batch = DnsTrustCandidateBatch.objects.create(
            source_type=DnsTrustCandidateBatch.SOURCE_DISCOVERY,
            source_label="unit-bulk",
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

        payload = bulk_review_host_candidates(batch_id=batch.id, approve=True, domain_ids=[self.domain.id])
        self.assertEqual(payload["hostCount"], 2)
        self.assertTrue(DnsTrustRecordBaseline.objects.filter(host=second_host, rrvalue="3.3.3.3").exists())

    def test_bulk_review_host_candidates_refreshes_batch_once(self):
        second_host = DnsTrustHost.objects.create(domain=self.domain, fqdn="api2.example.com", baseline_status=DnsTrustHost.STATUS_DRAFT)
        batch = DnsTrustCandidateBatch.objects.create(
            source_type=DnsTrustCandidateBatch.SOURCE_DISCOVERY,
            source_label="unit-bulk-refresh",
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
            rrname="api2.example.com",
            rrtype="A",
            rrvalue="3.3.3.3",
        )
        progress = []

        with mock.patch(
            "dnsrisk.services._refresh_candidate_batch_status",
            wraps=dnsrisk_services._refresh_candidate_batch_status,
        ) as refresh_mock:
            payload = bulk_review_host_candidates(
                batch_id=batch.id,
                approve=True,
                domain_ids=[self.domain.id],
                host_batch_size=1,
                progress_callback=lambda reviewed, total, record_count: progress.append((reviewed, total, record_count)),
            )

        self.assertEqual(payload["hostCount"], 2)
        self.assertEqual(refresh_mock.call_count, 1)
        self.assertEqual(progress, [(1, 2, 1), (2, 2, 2)])

    def test_record_dns_observation_skips_verdict_for_draft_host(self):
        draft_host = DnsTrustHost.objects.create(
            domain=self.domain,
            fqdn="draft.example.com",
            baseline_status=DnsTrustHost.STATUS_DRAFT,
        )
        DnsTrustRecordBaseline.objects.create(
            host=draft_host,
            section="answer",
            rrname="draft.example.com",
            rrtype="A",
            rrvalue="9.9.9.9",
        )
        snapshot = record_dns_observation(
            None,
            {
                "fqdn": "draft.example.com",
                "zone_domain": "example.com",
                "resolver_ip": "8.8.8.8",
                "compare_with_trust": True,
                "status": "failed",
                "rcode": "NXDOMAIN",
                "query_plan": [],
                "flags": {},
                "ns_name_list": [],
                "ns_glue_ip_list": [],
                "unique_ip_set": [],
                "records": [],
            },
        )
        self.assertEqual(snapshot.host_id, draft_host.id)
        self.assertFalse(DnsRiskVerdictLatest.objects.filter(host=draft_host).exists())

    def test_create_scan_job_only_selects_trusted_hosts(self):
        DnsTrustHost.objects.create(
            domain=self.domain,
            fqdn="draft2.example.com",
            baseline_status=DnsTrustHost.STATUS_DRAFT,
        )
        job = create_scan_job(environment="prod", domain_ids=[self.domain.id], auto_start=False)
        self.assertEqual(job.total_hosts, 1)

    def test_batch_scan_query_plan_excludes_wildcard_and_axfr(self):
        apex = DnsTrustHost.objects.create(domain=self.domain, fqdn="example.com", baseline_status=DnsTrustHost.STATUS_TRUSTED)
        plan = build_batch_scan_query_plan(apex)
        self.assertEqual([item["record_type"] for item in plan], ["A", "AAAA", "NS", "SOA"])

    def test_run_scan_job_sync_creates_suspicious_result(self):
        job = create_scan_job(environment="prod", host_ids=[self.host.id], auto_start=False)

        def fake_execute_dns_probe(target, options, region=None, node=None):
            return {
                "success": False,
                "status": "failed",
                "resolved_target": target,
                "latency_ms": None,
                "error_code": "dns_failed",
                "error_message": "NXDOMAIN",
                "raw_payload": {},
                "detail": {
                    "observation_payload": {
                        "fqdn": "www.example.com",
                        "zone_domain": "example.com",
                        "resolver_ip": "8.8.8.8",
                        "server_mode": "resolver",
                        "compare_with_trust": True,
                        "status": "failed",
                        "summary_message": "NXDOMAIN / answers=0",
                        "latency_ms": None,
                        "rcode": "NXDOMAIN",
                        "error_code": "dns_failed",
                        "error_kind": "",
                        "query_plan": options["query_plan"],
                        "raw_output": "",
                        "flags": {
                            "tldRootProbe": {
                                "available": True,
                                "evaluable": True,
                                "source": "tldRootProbe",
                                "serverCount": 2,
                                "successCount": 0,
                                "failureCount": 2,
                                "observedNs": [],
                                "observedGlueIps": [],
                                "outcomes": [
                                    {"server": "198.41.0.4", "success": False, "rcode": "NXDOMAIN", "errorKind": "", "ns": [], "glueIps": []},
                                    {"server": "199.9.14.201", "success": False, "rcode": "NXDOMAIN", "errorKind": "", "ns": [], "glueIps": []},
                                ],
                            }
                        },
                        "ns_name_list": [],
                        "ns_glue_ip_list": [],
                        "unique_ip_set": [],
                        "soa_mname": "",
                        "soa_serial": "",
                        "random_label": "",
                        "wildcard_hit": False,
                        "axfr_success": False,
                        "axfr_record_count": 0,
                        "axfr_zone_hash": "",
                        "records": [],
                    }
                },
            }

        with mock.patch("netprobe.services.executors.execute_dns_probe", side_effect=fake_execute_dns_probe):
            run_scan_job_sync(job.id)

        job.refresh_from_db()
        result = DnsBatchScanResult.objects.get(job=job, host=self.host)
        self.assertEqual(job.status, DnsBatchScanJob.STATUS_COMPLETED)
        self.assertEqual(result.status, DnsBatchScanResult.STATUS_SUSPICIOUS)
        self.assertIn("tld_deleted", result.risk_types)
        self.assertIn("tld_deleted", result.summary_message)

    def _fake_normal_dns_result(self, target, options):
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
                    "zone_domain": "example.com",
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
                        "resolutionTrace": {
                            "status": "complete",
                            "hops": [
                                {
                                    "index": 3,
                                    "role": "auth",
                                    "server": "1.1.1.53",
                                    "rcode": "NOERROR",
                                    "errorKind": "",
                                    "flags": {"aa": True},
                                    "answer": ["%s. 300 IN A 1.1.1.1" % target],
                                    "ns": [],
                                    "glueIps": [],
                                }
                            ],
                            "errors": [],
                            "rawSummary": "auth normal",
                        },
                        "tldRootProbe": {
                            "available": True,
                            "evaluable": True,
                            "source": "tldRootProbe",
                            "serverCount": 2,
                            "successCount": 2,
                            "failureCount": 0,
                            "observedNs": ["a.gtld-servers.net", "b.gtld-servers.net"],
                            "observedGlueIps": ["198.41.0.4", "199.9.14.201"],
                            "outcomes": [
                                {"server": "198.41.0.4", "success": True, "rcode": "NOERROR", "errorKind": "", "ns": ["a.gtld-servers.net", "b.gtld-servers.net"], "glueIps": ["198.41.0.4", "199.9.14.201"]},
                                {"server": "199.9.14.201", "success": True, "rcode": "NOERROR", "errorKind": "", "ns": ["a.gtld-servers.net", "b.gtld-servers.net"], "glueIps": ["198.41.0.4", "199.9.14.201"]},
                            ],
                        }
                    },
                    "records": [record],
                    "unique_ip_set": ["1.1.1.1"],
                    "records_step_outcomes": [],
                }
            },
        }

    def test_run_scan_job_sync_includes_normal_verdicts_in_evidence(self):
        job = create_scan_job(environment="prod", host_ids=[self.host.id], auto_start=False)
        with mock.patch(
            "netprobe.services.executors.execute_dns_probe",
            side_effect=lambda target, options, region=None, node=None: self._fake_normal_dns_result(target, options),
        ):
            run_scan_job_sync(job.id)

        result = DnsBatchScanResult.objects.get(job=job, host=self.host)
        self.assertEqual(result.status, DnsBatchScanResult.STATUS_NORMAL)
        verdicts = result.evidence["verdicts"]
        self.assertEqual(len(verdicts), 7)
        self.assertTrue(all(item["status"] == DnsRiskVerdictLatest.STATUS_NORMAL for item in verdicts))
        self.assertEqual(result.evidence["suspiciousRiskTypes"], [])
        self.assertEqual(len(result.evidence["normalRiskTypes"]), 7)

    def test_run_scan_job_sync_uses_baseline_free_verdicts_without_baseline(self):
        missing_domain = DnsTrustDomain.objects.create(domain="missing.example", environment="prod")
        missing_host = DnsTrustHost.objects.create(domain=missing_domain, fqdn="www.missing.example")
        job = create_scan_job(environment="prod", host_ids=[missing_host.id], auto_start=False)
        with mock.patch(
            "netprobe.services.executors.execute_dns_probe",
            side_effect=lambda target, options, region=None, node=None: self._fake_normal_dns_result(target, options),
        ):
            run_scan_job_sync(job.id)

        result = DnsBatchScanResult.objects.get(job=job, host=missing_host)
        self.assertNotEqual(result.status, DnsBatchScanResult.STATUS_INSUFFICIENT_BASELINE)
        verdicts = result.evidence["verdicts"]
        self.assertEqual(len(verdicts), 7)
        statuses = {item["status"] for item in verdicts}
        self.assertNotIn(DnsRiskVerdictLatest.STATUS_INSUFFICIENT_BASELINE, statuses)
        self.assertIn(DnsRiskVerdictLatest.STATUS_NORMAL, statuses)
        self.assertTrue(any(item["summary"] for item in verdicts))

    def test_run_scan_job_records_verdicts_only_on_the_hosts_of_the_job(self):
        # 生产环境和靶场各有一台同名主机 www.example.com。任务指定的是靶场那台，
        # 判定不能因为按域名查找而记到生产主机上
        lab_domain = DnsTrustDomain.objects.create(domain="example.com", environment="lab")
        lab_host = DnsTrustHost.objects.create(domain=lab_domain, fqdn="www.example.com", baseline_status=DnsTrustHost.STATUS_TRUSTED)
        DnsTrustTldBaseline.objects.create(
            environment="lab",
            tld="com",
            ns_names_text=json.dumps(["a.gtld-servers.net", "b.gtld-servers.net"]),
            glue_ips_text=json.dumps(["198.41.0.4", "199.9.14.201"]),
            enabled=True,
        )
        DnsTrustRecordBaseline.objects.create(
            host=lab_host,
            section=DnsTrustRecordBaseline.SECTION_ANSWER,
            rrname="www.example.com",
            rrtype="A",
            rrvalue="1.1.1.1",
            ttl_min=300,
            ttl_max=300,
        )
        job = create_scan_job(environment="lab", host_ids=[lab_host.id], auto_start=False)

        def fake_execute_dns_probe(target, options, region=None, node=None):
            # 和真实执行器一样，把任务指定的主机 id 带回观测结果
            return {
                "success": False,
                "status": "failed",
                "resolved_target": target,
                "latency_ms": None,
                "error_code": "dns_failed",
                "error_message": "NXDOMAIN",
                "raw_payload": {},
                "detail": {
                    "observation_payload": {
                        "fqdn": "www.example.com",
                        "host_id": options.get("hostId"),
                        "zone_domain": "example.com",
                        "resolver_ip": "8.8.8.8",
                        "server_mode": "resolver",
                        "compare_with_trust": True,
                        "status": "failed",
                        "summary_message": "NXDOMAIN / answers=0",
                        "latency_ms": None,
                        "rcode": "NXDOMAIN",
                        "error_code": "dns_failed",
                        "error_kind": "",
                        "query_plan": options["query_plan"],
                        "raw_output": "",
                        "flags": {
                            "tldRootProbe": {
                                "available": True,
                                "evaluable": True,
                                "source": "tldRootProbe",
                                "serverCount": 2,
                                "successCount": 0,
                                "failureCount": 2,
                                "observedNs": [],
                                "observedGlueIps": [],
                                "outcomes": [
                                    {"server": "198.41.0.4", "success": False, "rcode": "NXDOMAIN", "errorKind": "", "ns": [], "glueIps": []},
                                    {"server": "199.9.14.201", "success": False, "rcode": "NXDOMAIN", "errorKind": "", "ns": [], "glueIps": []},
                                ],
                            }
                        },
                        "ns_name_list": [],
                        "ns_glue_ip_list": [],
                        "unique_ip_set": [],
                        "soa_mname": "",
                        "soa_serial": "",
                        "random_label": "",
                        "wildcard_hit": False,
                        "axfr_success": False,
                        "axfr_record_count": 0,
                        "axfr_zone_hash": "",
                        "records": [],
                    }
                },
            }

        with mock.patch("netprobe.services.executors.execute_dns_probe", side_effect=fake_execute_dns_probe):
            run_scan_job_sync(job.id)

        job.refresh_from_db()
        self.assertEqual(job.status, DnsBatchScanJob.STATUS_COMPLETED)
        result = DnsBatchScanResult.objects.get(job=job, host=lab_host)
        self.assertEqual(result.status, DnsBatchScanResult.STATUS_SUSPICIOUS)
        self.assertIn("tld_deleted", result.risk_types)
        lab_verdict = DnsRiskVerdictLatest.objects.get(host=lab_host, risk_type="tld_deleted")
        self.assertEqual(lab_verdict.status, DnsRiskVerdictLatest.STATUS_SUSPICIOUS)
        # 同名的生产主机不能被写入任何判定和快照
        self.assertEqual(DnsRiskVerdictLatest.objects.filter(host=self.host).count(), 0)
        self.assertEqual(DnsObservationSnapshot.objects.filter(host=self.host).count(), 0)

    def test_find_trust_host_honors_host_id(self):
        lab_domain = DnsTrustDomain.objects.create(domain="example.com", environment="lab")
        lab_host = DnsTrustHost.objects.create(domain=lab_domain, fqdn="www.example.com")

        self.assertEqual(dnsrisk_services.find_trust_host("www.example.com"), self.host)
        self.assertEqual(dnsrisk_services.find_trust_host("www.example.com", host_id=lab_host.id), lab_host)
        # 指定的主机不存在时不能退回到同名的其它主机
        self.assertIsNone(dnsrisk_services.find_trust_host("www.example.com", host_id=lab_host.id + 1000))

    def test_local_scan_probe_does_not_persist_inside_probe_worker(self):
        job = create_scan_job(environment="prod", host_ids=[self.host.id], auto_start=False)
        probe_payload = {
            "success": True,
            "status": "success",
            "resolved_target": self.host.fqdn,
            "latency_ms": 12.5,
            "error_code": "",
            "error_message": "",
            "raw_payload": {},
            "detail": {"observation_payload": {"fqdn": self.host.fqdn, "records": []}},
        }

        with mock.patch("netprobe.services.executors.execute_dns_probe", return_value=probe_payload), mock.patch(
            "dnsrisk.services._persist_scan_host_result"
        ) as persist_result, mock.patch("dnsrisk.services._persist_scan_error_result") as persist_error:
            payload = dnsrisk_services._execute_scan_host_locally(job, self.host)

        self.assertEqual(payload["kind"], "probe_result")
        self.assertEqual(payload["hostId"], self.host.id)
        self.assertEqual(payload["resultPayload"], probe_payload)
        persist_result.assert_not_called()
        persist_error.assert_not_called()
        self.assertFalse(DnsBatchScanResult.objects.filter(job=job).exists())

    def test_local_scan_probe_worker_uses_prebuilt_options(self):
        job = create_scan_job(environment="prod", host_ids=[self.host.id], auto_start=False)
        probe_task = {
            "hostId": self.host.id,
            "fqdn": self.host.fqdn,
            "options": {"resolver": "8.8.8.8", "query_plan": []},
        }

        with mock.patch("netprobe.services.executors.execute_dns_probe", return_value={"success": True}), mock.patch(
            "dnsrisk.services._build_scan_probe_task"
        ) as build_task:
            payload = dnsrisk_services._execute_scan_host_locally(job, self.host, probe_task)

        self.assertEqual(payload["kind"], "probe_result")
        self.assertEqual(payload["hostId"], self.host.id)
        build_task.assert_not_called()

    def test_remote_scan_chunk_returns_probe_payloads_without_persisting(self):
        job = create_scan_job(environment="prod", host_ids=[self.host.id], auto_start=False)
        async_result = mock.Mock()
        async_result.get.return_value = {
            "steps": [
                {
                    "stepId": self.host.id,
                    "success": True,
                    "resolvedTarget": self.host.fqdn,
                    "latencyMs": 7.5,
                    "detail": {"observation_payload": {"fqdn": self.host.fqdn, "records": []}},
                }
            ]
        }

        with mock.patch("dnsrisk.services._dispatch_probe_steps_to_agent", return_value=async_result), mock.patch(
            "dnsrisk.services._persist_scan_host_result"
        ) as persist_result, mock.patch("dnsrisk.services._persist_scan_error_result") as persist_error:
            payloads = dnsrisk_services._run_remote_scan_chunk(job, [self.host], mock.Mock(code="node-a"))

        self.assertEqual(len(payloads), 1)
        self.assertEqual(payloads[0]["kind"], "probe_result")
        self.assertEqual(payloads[0]["hostId"], self.host.id)
        self.assertEqual(payloads[0]["resultPayload"]["latency_ms"], 7.5)
        persist_result.assert_not_called()
        persist_error.assert_not_called()
        self.assertFalse(DnsBatchScanResult.objects.filter(job=job).exists())

    def test_scan_summary_top_risk_domains_counts_probe_rows(self):
        second_host = DnsTrustHost.objects.create(domain=self.domain, fqdn="api.example.com")
        job = create_scan_job(environment="prod", host_ids=[self.host.id, second_host.id], auto_start=False)
        DnsBatchScanResult.objects.create(
            job=job,
            domain=self.domain,
            host=self.host,
            status=DnsBatchScanResult.STATUS_SUSPICIOUS,
            severity="medium",
            suspicious_count=2,
            summary_message="发现 2 类需复核 DNS 异常",
            rcode="NOERROR",
            error_kind="",
            risk_types_text='["record_deletion","ns_ip_hijack"]',
            evidence_text='{"confidenceTier":"review_required"}',
        )
        DnsBatchScanResult.objects.create(
            job=job,
            domain=self.domain,
            host=second_host,
            status=DnsBatchScanResult.STATUS_SUSPICIOUS,
            severity="medium",
            suspicious_count=1,
            summary_message="发现 1 类需复核 DNS 异常",
            rcode="NOERROR",
            error_kind="",
            risk_types_text='["ns_ip_hijack"]',
            evidence_text='{"confidenceTier":"review_required"}',
        )

        aggregate = dnsrisk_services._build_scan_summary_from_db(job)

        self.assertEqual(aggregate["summary"]["topRiskDomains"], [{"domain": "example.com", "riskCount": 2}])

    def test_build_scan_job_report_context_with_normal_only_results(self):
        job = create_scan_job(environment="prod", host_ids=[self.host.id], auto_start=False)
        DnsBatchScanResult.objects.create(
            job=job,
            domain=self.domain,
            host=self.host,
            status=DnsBatchScanResult.STATUS_NORMAL,
            severity="",
            suspicious_count=0,
            summary_message="扫描完成，未发现 DNS 异常",
            rcode="NOERROR",
            error_kind="",
            risk_types_text="[]",
            evidence_text="{}",
        )
        job.status = DnsBatchScanJob.STATUS_COMPLETED
        job.success_hosts = 1
        job.suspicious_hosts = 0
        job.error_hosts = 0
        job.processed_hosts = 1
        job.save(update_fields=["status", "success_hosts", "suspicious_hosts", "error_hosts", "processed_hosts", "update_time"])

        context = build_scan_job_report_context(job.id)

        self.assertEqual(context["summary"]["totalHosts"], 1)
        self.assertEqual(context["summary"]["suspiciousHosts"], 0)
        self.assertFalse(context["hasSuspicious"])
        self.assertEqual(context["riskOverview"], [])
        self.assertEqual(context["suspiciousDetails"], [])

    def test_build_scan_job_report_context_separates_suspicious_and_error_rows(self):
        second_host = DnsTrustHost.objects.create(domain=self.domain, fqdn="api.example.com")
        error_host = DnsTrustHost.objects.create(domain=self.domain, fqdn="err.example.com")
        job = create_scan_job(environment="prod", host_ids=[self.host.id, second_host.id, error_host.id], auto_start=False)
        DnsBatchScanResult.objects.create(
            job=job,
            domain=self.domain,
            host=self.host,
            status=DnsBatchScanResult.STATUS_SUSPICIOUS,
            severity="medium",
            suspicious_count=2,
            summary_message="发现 tld_deleted, tld_tampered",
            rcode="NXDOMAIN",
            error_kind="",
            risk_types_text='["tld_deleted","tld_tampered"]',
            evidence_text='{"confidenceTier":"review_required","confidenceLabel":"需复核异常"}',
        )
        DnsBatchScanResult.objects.create(
            job=job,
            domain=self.domain,
            host=second_host,
            status=DnsBatchScanResult.STATUS_SUSPICIOUS,
            severity="medium",
            suspicious_count=1,
            summary_message="发现 tld_deleted",
            rcode="NXDOMAIN",
            error_kind="",
            risk_types_text='["tld_deleted"]',
            evidence_text='{"confidenceTier":"review_required","confidenceLabel":"需复核异常"}',
        )
        DnsBatchScanResult.objects.create(
            job=job,
            domain=self.domain,
            host=error_host,
            status=DnsBatchScanResult.STATUS_ERROR,
            severity="",
            suspicious_count=0,
            summary_message="probe timeout",
            rcode="",
            error_kind="probe_timeout",
            risk_types_text="[]",
            evidence_text="{}",
        )
        job.status = DnsBatchScanJob.STATUS_COMPLETED
        job.success_hosts = 0
        job.suspicious_hosts = 2
        job.error_hosts = 1
        job.processed_hosts = 3
        job.save(update_fields=["status", "success_hosts", "suspicious_hosts", "error_hosts", "processed_hosts", "update_time"])

        context = build_scan_job_report_context(job.id, sample_limit=1)
        distribution = {item["riskType"]: item["count"] for item in context["riskDistribution"]}
        groups = {item["riskType"]: item for item in context["riskGroups"]}

        self.assertEqual(distribution["tld_deleted"], 2)
        self.assertEqual(distribution["tld_tampered"], 1)
        self.assertEqual(len(groups["tld_deleted"]["samples"]), 1)
        self.assertEqual(len(context["suspiciousDetails"]), 2)
        self.assertEqual(len(context["errorDetails"]), 1)
        self.assertEqual(context["errorDetails"][0]["hostFqdn"], "err.example.com")

    def test_create_monitor_profile_and_run_due_profiles(self):
        profile = create_monitor_profile(
            name="prod-60s",
            environment="prod",
            resolver="223.5.5.5",
            resolver_pool=["223.5.5.5", "119.29.29.29"],
            interval_seconds=60,
            timeout=2,
            concurrency=5,
        )
        with mock.patch("dnsrisk.services.start_scan_job", return_value=False):
            payload = run_due_monitor_profiles(environment="prod")
        profile.refresh_from_db()
        self.assertGreaterEqual(payload["triggeredCount"], 1)
        self.assertIsNotNone(profile.last_job_id)
        self.assertEqual(profile.resolver_pool, ["223.5.5.5", "119.29.29.29", "180.76.76.76"])

    def test_candidate_rows_include_delegation_chain_ns_and_glue(self):
        from dnsrisk.services import _build_candidate_rows_from_observation

        domain = DnsTrustDomain.objects.create(domain="dns4test.com", environment="prod")
        host = DnsTrustHost.objects.create(domain=domain, fqdn="www.pn.pinning.dns4test.com")
        payload = {
            "query_plan": [{"query_name": host.fqdn, "record_type": "A", "transport": "udp", "server_mode": "resolver"}],
            "records": [],
            "step_outcomes": [],
            "flags": {
                "delegationChain": [
                    {
                        "zone": "pn.pinning.dns4test.com",
                        "nsNames": ["ns1.pn.pinning.dns4test.com"],
                        "glueIps": ["43.159.197.154"],
                        "glueMap": {"ns1.pn.pinning.dns4test.com": ["43.159.197.154"]},
                    }
                ]
            },
        }
        rows, _ns_values, _summary = _build_candidate_rows_from_observation(host, payload)
        tuples = {(row["section"], row["rrname"], row["rrtype"], row["rrvalue"]) for row in rows}
        self.assertIn(("authority", "pn.pinning.dns4test.com", "NS", "ns1.pn.pinning.dns4test.com"), tuples)
        self.assertIn(("additional", "ns1.pn.pinning.dns4test.com", "A", "43.159.197.154"), tuples)

    def test_get_ownership_kpi_payload_reports_targets(self):
        create_monitor_profile(name="prod-60s", environment="prod", interval_seconds=60, target_detection_seconds=120)
        create_scan_job(environment="prod", host_ids=[self.host.id], requested_by=None, auto_start=False)
        job = DnsBatchScanJob.objects.order_by("-id").first()
        job.status = DnsBatchScanJob.STATUS_COMPLETED
        job.processed_hosts = 1
        job.success_hosts = 1
        job.suspicious_hosts = 0
        job.error_hosts = 0
        job.started_at = timezone.now()
        job.finished_at = timezone.now()
        job.save(
            update_fields=[
                "status",
                "processed_hosts",
                "success_hosts",
                "suspicious_hosts",
                "error_hosts",
                "started_at",
                "finished_at",
                "update_time",
            ]
        )
        payload = get_ownership_kpi_payload(environment="prod")
        self.assertEqual(payload["recentCompletedJobCount"], 1)
        self.assertEqual(payload["recentMeasuredHostCount"], 1)
        self.assertEqual(payload["recentNormalHostCount"], 1)
        self.assertGreaterEqual(payload["supportedMethodCount"], 3)
        self.assertTrue(payload["methodQualified"])
