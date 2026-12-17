# -*- coding: utf-8 -*-
"""固定规则回归集：覆盖正常、删除、劫持、拒绝、无服务、黑洞等场景。"""
import json
from django.test import TestCase

from dnsrisk.models import (
    DnsRiskFeedback,
    DnsRiskVerdictLatest,
    DnsTrustDomain,
    DnsTrustHost,
    DnsTrustRecordBaseline,
)
from dnsrisk.services import get_rule_quality_stats, submit_risk_feedback


class RuleRegressionTests(TestCase):
    def _make_host(self, baseline_records=None, fqdn="regression.example.com", env="prod"):
        domain = DnsTrustDomain.objects.create(domain=fqdn, environment=env)
        host = DnsTrustHost.objects.create(
            domain=domain,
            fqdn=fqdn,
            baseline_status=DnsTrustHost.STATUS_TRUSTED,
            baseline_egress_version="",
            baseline_approved_at=None,
            baseline_note="regression baseline",
        )
        for rrname, rrtype, rrvalue in baseline_records or []:
            DnsTrustRecordBaseline.objects.create(
                host=host,
                section="answer",
                rrname=rrname,
                rrtype=rrtype,
                rrvalue=rrvalue,
                ttl_min=300,
                ttl_max=300,
            )
        return host

    def _make_observation(self, host, records=None, rcode="NOERROR", error_kind="", flags=None, fqdn=None):
        from dnsrisk.services import record_dns_observation

        fqdn = fqdn or host.fqdn
        observation = {
            "fqdn": fqdn,
            "zone_domain": host.domain.domain,
            "resolver_ip": "223.5.5.5",
            "server_mode": "resolver",
            "compare_with_trust": True,
            "status": "success" if rcode == "NOERROR" else "failed",
            "rcode": rcode,
            "error_kind": error_kind,
            "error_code": "" if not error_kind else "dns_failed",
            "latency_ms": 20,
            "query_plan": [],
            "flags": flags or {},
            "ns_name_list": [],
            "ns_glue_ip_list": [],
            "unique_ip_set": [item["rrvalue"] for item in (records or []) if item.get("rrtype") in {"A", "AAAA"}],
            "records": records or [],
            "method_evidence": [],
        }
        return record_dns_observation(None, observation, allowed_risks=None, host=host)

    def _record(self, step_index, query_name, query_type, rrname, rrtype, rrvalue, section="answer"):
        return {
            "step_index": step_index,
            "repeat_index": 1,
            "query_name": query_name,
            "query_type": query_type,
            "transport": "tcp",
            "server_mode": "resolver",
            "section": section,
            "rrname": rrname,
            "rrtype": rrtype,
            "rrvalue": rrvalue,
            "ttl": 300,
            "value_kind": "ip" if rrtype in {"A", "AAAA"} else "domain",
            "ip_class": "public" if rrtype in {"A", "AAAA"} else "",
            "raw_line": "%s %s IN %s %s" % (rrname, 300, rrtype, rrvalue),
        }

    def _suspicious_types(self, snapshot, allowed):
        from dnsrisk.risk_rules import evaluate_snapshot

        evaluate_snapshot(snapshot, allowed_risks=allowed)
        return set(
            DnsRiskVerdictLatest.objects.filter(
                host=snapshot.host,
                snapshot=snapshot,
                status=DnsRiskVerdictLatest.STATUS_SUSPICIOUS,
            ).values_list("risk_type", flat=True)
        )

    def test_normal_scenario_no_suspicious(self):
        host = self._make_host([
            ("regression.example.com", "A", "1.2.3.4"),
            ("regression.example.com", "NS", "ns1.regression.example.com."),
        ])
        snapshot = self._make_observation(
            host,
            records=[
                self._record(1, host.fqdn, "A", host.fqdn, "A", "1.2.3.4"),
                self._record(2, host.domain.domain, "NS", host.domain.domain, "NS", "ns1.regression.example.com."),
            ],
        )
        suspicious = self._suspicious_types(snapshot, ["empty_answer", "record_deletion", "ns_ip_hijack", "ns_name_hijack"])
        self.assertEqual(suspicious, set())

    def test_record_deletion_scenario_alerts(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        snapshot = self._make_observation(host, records=[] , rcode="NXDOMAIN")
        suspicious = self._suspicious_types(snapshot, ["record_deletion"])
        self.assertEqual(suspicious, {"record_deletion"})

    def test_ns_name_hijack_scenario_alerts(self):
        host = self._make_host([("regression.example.com", "NS", "ns1.regression.example.com.")])
        snapshot = self._make_observation(
            host,
            records=[
                self._record(1, host.domain.domain, "NS", host.domain.domain, "NS", "ns1.evil.example."),
            ],
        )
        suspicious = self._suspicious_types(snapshot, ["ns_name_hijack"])
        self.assertEqual(suspicious, {"ns_name_hijack"})

    def test_ns_ip_hijack_scenario_alerts(self):
        host = self._make_host([
            ("regression.example.com", "NS", "ns1.regression.example.com."),
            ("ns1.regression.example.com", "A", "1.1.1.1"),
        ])
        snapshot = self._make_observation(
            host,
            records=[
                self._record(1, host.domain.domain, "NS", host.domain.domain, "NS", "ns1.regression.example.com."),
                self._record(2, "ns1.regression.example.com", "A", "ns1.regression.example.com", "A", "2.2.2.2", section="additional"),
            ],
        )
        suspicious = self._suspicious_types(snapshot, ["ns_ip_hijack"])
        self.assertEqual(suspicious, {"ns_ip_hijack"})

    def test_refused_scenario_alerts(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        snapshot = self._make_observation(host, records=[], rcode="REFUSED")
        self.assertEqual(self._suspicious_types(snapshot, ["refused"]), {"refused"})

    def test_no_service_scenario_alerts_only_for_baseline_required_type(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        flags = {"stepOutcomes": [{"record_type": "A", "success": False, "error_kind": "servfail"}]}
        snapshot = self._make_observation(host, records=[], rcode="SERVFAIL", error_kind="servfail", flags=flags)
        self.assertEqual(self._suspicious_types(snapshot, ["no_service"]), {"no_service"})

    def test_unreach_scenario_alerts(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        snapshot = self._make_observation(host, records=[], rcode="TIMEOUT", error_kind="timeout")
        self.assertEqual(self._suspicious_types(snapshot, ["unreach"]), {"unreach"})

    def test_dnssec_invalid_marks_resolution_path_anomaly(self):
        host = self._make_host([
            ("regression.example.com", "A", "1.2.3.4"),
            ("regression.example.com", "NS", "ns1.regression.example.com."),
        ])
        flags = {
            "resolutionTrace": {
                "status": "complete",
                "terminalNs": ["ns1.regression.example.com"],
                "terminalIps": ["1.1.1.53"],
                "errors": [],
                "hops": [
                    {"index": 3, "role": "auth", "server": "1.1.1.53", "rcode": "NOERROR", "errorKind": "", "flags": {"aa": True}, "ns": ["ns1.regression.example.com"], "answer": ["regression.example.com. 300 IN A 1.2.3.4"]},
                ],
                "rawSummary": "status=complete",
            },
            "dnssecValidation": {"status": "invalid", "reasons": ["ds_dnskey_mismatch"]},
        }
        snapshot = self._make_observation(
            host,
            records=[self._record(1, host.fqdn, "A", host.fqdn, "A", "1.2.3.4")],
            flags=flags,
        )
        evaluate = self._suspicious_types(snapshot, ["resolution_path_anomaly"])
        self.assertEqual(evaluate, {"resolution_path_anomaly"})
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="resolution_path_anomaly")
        self.assertIn("dnssec_validation_failed", verdict.evidence["traceMismatchReasons"])
        self.assertIn("factSources", verdict.evidence)
        self.assertIn("registry", verdict.evidence["factSources"])
        self.assertIn("resolver", verdict.evidence["factSources"])
        self.assertIn("authority", verdict.evidence["factSources"])
        self.assertEqual(verdict.evidence["dnssecValidation"]["status"], "invalid")
        self.assertTrue(verdict.rule_version)
        self.assertTrue(verdict.confidence_tier)

    def test_missing_baseline_reports_insufficient_baseline_not_normal(self):
        host = self._make_host([])
        snapshot = self._make_observation(
            host,
            records=[self._record(1, host.fqdn, "A", host.fqdn, "A", "1.2.3.4")],
        )
        from dnsrisk.risk_rules import evaluate_snapshot

        evaluate_snapshot(snapshot, allowed_risks=["record_deletion", "resolution_path_anomaly"])
        baseline_dependent_risks = {
            "empty_answer", "record_deletion", "resolution_path_anomaly",
            "latency_distribution_anomaly", "route_path_anomaly",
            "ns_ip_hijack", "ns_name_hijack",
        }
        verdicts = list(DnsRiskVerdictLatest.objects.filter(host=host, risk_type__in=baseline_dependent_risks))
        self.assertTrue(verdicts)
        for verdict in verdicts:
            self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_INSUFFICIENT_BASELINE)
            self.assertTrue(verdict.evidence.get("baselineInsufficient"))


class RiskFeedbackTests(TestCase):
    def test_feedback_and_rule_quality_metrics(self):
        from dnsrisk.models import DnsRiskVerdictLatest, DnsTrustDomain, DnsTrustHost

        domain = DnsTrustDomain.objects.create(domain="feedback.example.com", environment="prod")
        host = DnsTrustHost.objects.create(domain=domain, fqdn="feedback.example.com")
        verdict = DnsRiskVerdictLatest.objects.create(
            host=host,
            risk_type="record_deletion",
            status=DnsRiskVerdictLatest.STATUS_SUSPICIOUS,
            severity="medium",
            rule_version="test-rules-v1",
        )
        submit_risk_feedback(
            verdict_id=verdict.id,
            label="false_positive",
            note="正常下线",
        )
        verdict.refresh_from_db()
        self.assertEqual(verdict.review_status, DnsRiskVerdictLatest.REVIEW_STATUS_FALSE_POSITIVE)
        self.assertEqual(verdict.review_note, "正常下线")
        self.assertEqual(DnsRiskFeedback.objects.filter(verdict=verdict, label="false_positive").count(), 1)

        second = DnsRiskVerdictLatest.objects.create(
            host=host,
            risk_type="ns_name_hijack",
            status=DnsRiskVerdictLatest.STATUS_SUSPICIOUS,
            severity="high",
            rule_version="test-rules-v1",
        )
        submit_risk_feedback(verdict_id=second.id, label="confirmed", note="确认迁移被篡改")
        submit_risk_feedback(host_id=host.id, risk_type="empty_answer", label="false_negative", note="漏报回归样本")

        stats = get_rule_quality_stats(environment="prod", days=30)
        self.assertEqual(stats["byRiskType"]["record_deletion"]["falsePositive"], 1)
        self.assertEqual(stats["byRiskType"]["ns_name_hijack"]["confirmed"], 1)
        self.assertEqual(stats["byRiskType"]["ns_name_hijack"]["precision"], 1.0)
        self.assertEqual(stats["byRiskType"]["empty_answer"]["falseNegative"], 1)
        self.assertEqual(stats["summary"]["falsePositive"], 1)
        self.assertEqual(stats["summary"]["confirmed"], 1)
        self.assertEqual(stats["summary"]["falseNegative"], 1)
