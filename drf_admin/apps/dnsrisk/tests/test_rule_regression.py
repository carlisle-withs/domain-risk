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
    DnsTrustTldBaseline,
    DnsTrustRegistrationBaseline,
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

    def _make_tld_baseline(self, tld="com", env="prod", ns=None, glue=None):
        return DnsTrustTldBaseline.objects.create(
            environment=env,
            tld=tld,
            ns_names_text=json.dumps(ns or ["a.gtld-servers.net", "b.gtld-servers.net"]),
            glue_ips_text=json.dumps(glue or ["198.41.0.4", "199.9.14.201"]),
            egress_version="",
            enabled=True,
        )

    def _tld_root_probe(self, outcomes, **extra):
        payload = {
            "available": True,
            "evaluable": True,
            "source": "tldRootProbe",
            "tld": "com",
            "serverCount": len({item.get("server") for item in outcomes if item.get("server")}),
            "successCount": len([item for item in outcomes if item.get("success")]),
            "failureCount": len([item for item in outcomes if not item.get("success")]),
            "observedNs": sorted({name for item in outcomes for name in (item.get("ns") or [])}),
            "observedGlueIps": sorted({ip for item in outcomes for ip in (item.get("glueIps") or [])}),
            "outcomes": outcomes,
            "rawSummary": "tld root probe",
        }
        payload.update(extra)
        return payload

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
        return record_dns_observation(None, observation, allowed_risks=[], host=host)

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

    def _root_timeout_trace(self):
        return {
            "status": "failed",
            "hops": [
                {"index": 1, "role": "root", "server": "198.41.0.4", "rcode": "TIMEOUT", "errorKind": "timeout"},
                {"index": 1, "role": "root", "server": "199.9.14.201", "rcode": "TIMEOUT", "errorKind": "timeout"},
            ],
            "errors": [
                {"hop": 1, "role": "root", "server": "198.41.0.4", "type": "timeout"},
                {"hop": 1, "role": "root", "server": "199.9.14.201", "type": "timeout"},
            ],
            "rawSummary": "root timeout",
        }

    def _root_servfail_trace(self):
        return {
            "status": "failed",
            "hops": [
                {"index": 1, "role": "root", "server": "198.41.0.4", "rcode": "SERVFAIL", "errorKind": "servfail"},
                {"index": 1, "role": "root", "server": "199.9.14.201", "rcode": "SERVFAIL", "errorKind": "servfail"},
            ],
            "errors": [
                {"hop": 1, "role": "root", "server": "198.41.0.4", "type": "servfail"},
                {"hop": 1, "role": "root", "server": "199.9.14.201", "type": "servfail"},
            ],
            "rawSummary": "root servfail",
        }

    def _tld_trace(self, mode):
        if mode == "nxdomain":
            hops = [
                {"index": 2, "role": "tld", "server": "192.5.6.30", "rcode": "NXDOMAIN", "errorKind": "dns_error"},
                {"index": 2, "role": "tld", "server": "192.5.6.31", "rcode": "NXDOMAIN", "errorKind": "dns_error"},
            ]
        elif mode == "refused":
            hops = [
                {"index": 2, "role": "tld", "server": "192.5.6.30", "rcode": "REFUSED", "errorKind": "refused"},
                {"index": 2, "role": "tld", "server": "192.5.6.31", "rcode": "REFUSED", "errorKind": "refused"},
            ]
        elif mode == "empty_referral":
            hops = [
                {"index": 2, "role": "tld", "server": "192.5.6.30", "rcode": "NOERROR", "errorKind": "", "ns": [], "glueIps": []},
            ]
        elif mode == "delegation_ok":
            hops = [
                {"index": 2, "role": "tld", "server": "192.5.6.30", "rcode": "NOERROR", "errorKind": "", "ns": ["ns1.regression.example.com"], "glueIps": ["1.1.1.53"]},
            ]
        else:
            raise ValueError(mode)
        return {"status": "failed" if mode in {"nxdomain", "refused"} else "partial", "hops": hops, "errors": [], "rawSummary": "tld %s" % mode}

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
        snapshot = self._make_observation(
            host, records=[], rcode="NXDOMAIN",
            flags={"resolutionTrace": self._tld_trace("nxdomain")},
        )
        suspicious = self._suspicious_types(snapshot, ["record_deletion"])
        self.assertEqual(suspicious, {"record_deletion"})

    def test_tld_deleted_scenario_alerts(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        self._make_tld_baseline(tld="com")
        flags = {
            "tldRootProbe": self._tld_root_probe([
                {"server": "198.41.0.4", "success": False, "rcode": "NXDOMAIN", "errorKind": "", "ns": [], "glueIps": []},
                {"server": "199.9.14.201", "success": False, "rcode": "NXDOMAIN", "errorKind": "", "ns": [], "glueIps": []},
            ]),
        }
        snapshot = self._make_observation(host, records=[], rcode="NXDOMAIN", flags=flags)
        suspicious = self._suspicious_types(snapshot, ["tld_deleted", "tld_tampered"])
        self.assertEqual(suspicious, {"tld_deleted"})
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="tld_deleted")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_SUSPICIOUS)
        self.assertEqual(verdict.evidence["rootTldLayer"]["mode"], "tld_deleted")
        self.assertIn("tld_root_probe", verdict.evidence["supportingSources"])

    def test_tld_tampered_scenario_alerts(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        self._make_tld_baseline(tld="com")
        flags = {
            "tldRootProbe": self._tld_root_probe([
                {
                    "server": "198.41.0.4",
                    "success": True,
                    "rcode": "NOERROR",
                    "errorKind": "",
                    "ns": ["ns1.evil.example"],
                    "glueIps": ["9.9.9.9"],
                },
                {
                    "server": "199.9.14.201",
                    "success": True,
                    "rcode": "NOERROR",
                    "errorKind": "",
                    "ns": ["ns1.evil.example"],
                    "glueIps": ["9.9.9.9"],
                },
            ]),
        }
        snapshot = self._make_observation(host, records=[], flags=flags)
        suspicious = self._suspicious_types(snapshot, ["tld_deleted", "tld_tampered"])
        self.assertEqual(suspicious, {"tld_tampered"})
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="tld_tampered")
        self.assertEqual(verdict.evidence["rootTldLayer"]["mode"], "tld_tampered")

    def test_tld_root_normal_delegation_no_alert(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        self._make_tld_baseline(tld="com", ns=["a.gtld-servers.net", "b.gtld-servers.net"], glue=["198.41.0.4", "199.9.14.201"])
        flags = {
            "tldRootProbe": self._tld_root_probe([
                {
                    "server": "198.41.0.4",
                    "success": True,
                    "rcode": "NOERROR",
                    "errorKind": "",
                    "ns": ["a.gtld-servers.net", "b.gtld-servers.net"],
                    "glueIps": ["198.41.0.4", "199.9.14.201"],
                },
                {
                    "server": "199.9.14.201",
                    "success": True,
                    "rcode": "NOERROR",
                    "errorKind": "",
                    "ns": ["a.gtld-servers.net", "b.gtld-servers.net"],
                    "glueIps": ["198.41.0.4", "199.9.14.201"],
                },
            ]),
        }
        snapshot = self._make_observation(host, records=[], flags=flags)
        self.assertEqual(self._suspicious_types(snapshot, ["tld_deleted", "tld_tampered"]), set())
        self.assertEqual(
            DnsRiskVerdictLatest.objects.get(host=host, risk_type="tld_deleted").status,
            DnsRiskVerdictLatest.STATUS_NORMAL,
        )

    def test_tld_root_baseline_missing_uses_multi_root_consensus(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        snapshot = self._make_observation(
            host,
            records=[],
            flags={
                "tldRootProbe": self._tld_root_probe([
                    {"server": "198.41.0.4", "success": False, "rcode": "NXDOMAIN", "errorKind": "", "ns": [], "glueIps": []},
                    {"server": "199.9.14.201", "success": False, "rcode": "NXDOMAIN", "errorKind": "", "ns": [], "glueIps": []},
                ])
            },
        )
        self.assertEqual(self._suspicious_types(snapshot, ["tld_deleted", "tld_tampered"]), {"tld_deleted"})
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="tld_deleted")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_SUSPICIOUS)
        self.assertEqual(verdict.evidence["evaluationMode"], "baseline_free")
        self.assertEqual(verdict.evidence["rootTldLayer"]["mode"], "tld_deleted")
        self.assertTrue(verdict.evidence["rootTldLayer"]["baselineFree"])

    def test_tld_root_baseline_free_nxdomain_with_dns_error_kind_alerts_deleted(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        snapshot = self._make_observation(
            host,
            records=[],
            flags={
                "tldRootProbe": self._tld_root_probe([
                    {"server": "198.41.0.4", "success": False, "rcode": "NXDOMAIN", "errorKind": "dns_error", "ns": [], "glueIps": []},
                    {"server": "199.9.14.201", "success": False, "rcode": "NXDOMAIN", "errorKind": "dns_error", "ns": [], "glueIps": []},
                ])
            },
        )
        self.assertEqual(self._suspicious_types(snapshot, ["tld_deleted"]), {"tld_deleted"})
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="tld_deleted")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_SUSPICIOUS)
        self.assertEqual(verdict.evidence["rootTldLayer"]["mode"], "tld_deleted")

    def test_tld_root_with_baseline_nxdomain_with_dns_error_kind_alerts_deleted(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        self._make_tld_baseline(tld="com")
        snapshot = self._make_observation(
            host,
            records=[],
            flags={
                "tldRootProbe": self._tld_root_probe([
                    {"server": "198.41.0.4", "success": False, "rcode": "NXDOMAIN", "errorKind": "dns_error", "ns": [], "glueIps": []},
                    {"server": "199.9.14.201", "success": False, "rcode": "NXDOMAIN", "errorKind": "dns_error", "ns": [], "glueIps": []},
                ])
            },
        )
        self.assertEqual(self._suspicious_types(snapshot, ["tld_deleted"]), {"tld_deleted"})

    def test_tld_root_unknown_tld_not_reported_as_deleted(self):
        host = self._make_host([("www.rutld", "A", "1.2.3.4")], fqdn="www.rutld")
        snapshot = self._make_observation(
            host,
            records=[],
            flags={
                "tldRootProbe": self._tld_root_probe([
                    {"server": "198.41.0.4", "success": False, "rcode": "NXDOMAIN", "errorKind": "dns_error", "ns": [], "glueIps": []},
                    {"server": "199.9.14.201", "success": False, "rcode": "NXDOMAIN", "errorKind": "dns_error", "ns": [], "glueIps": []},
                ])
            },
        )
        self.assertEqual(self._suspicious_types(snapshot, ["tld_deleted", "tld_tampered"]), set())
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="tld_deleted")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_NORMAL)
        self.assertEqual(verdict.evidence["rootTldLayer"]["mode"], "unknown_tld")
        self.assertIn("不属于顶级域消失风险", verdict.summary_message)

    def test_tld_root_conflicting_responses_are_insufficient_evidence(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        self._make_tld_baseline(tld="com")
        flags = {
            "tldRootProbe": self._tld_root_probe([
                {
                    "server": "198.41.0.4",
                    "success": True,
                    "rcode": "NOERROR",
                    "errorKind": "",
                    "ns": ["a.gtld-servers.net", "b.gtld-servers.net"],
                    "glueIps": ["198.41.0.4", "199.9.14.201"],
                },
                {"server": "199.9.14.201", "success": False, "rcode": "NXDOMAIN", "errorKind": "", "ns": [], "glueIps": []},
            ]),
        }
        snapshot = self._make_observation(host, records=[], flags=flags)
        self.assertEqual(self._suspicious_types(snapshot, ["tld_deleted", "tld_tampered"]), {"tld_tampered"})
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="tld_tampered")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_SUSPICIOUS)
        self.assertEqual(verdict.evidence["rootTldLayer"]["mode"], "conflicting_root_responses")

    def test_tld_root_requires_two_root_responses(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        self._make_tld_baseline(tld="com")
        snapshot = self._make_observation(
            host,
            records=[],
            flags={
                "tldRootProbe": self._tld_root_probe([
                    {"server": "198.41.0.4", "success": False, "rcode": "NXDOMAIN", "errorKind": "", "ns": [], "glueIps": []},
                ])
            },
        )
        self.assertEqual(self._suspicious_types(snapshot, ["tld_deleted", "tld_tampered"]), set())
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="tld_deleted")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_NORMAL)
        self.assertEqual(verdict.evidence["rootTldLayer"]["reason"], "insufficient_root_responses")

    def test_tld_server_unreach_attributed_to_first_category(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        snapshot = self._make_observation(
            host,
            records=[],
            rcode="TIMEOUT",
            error_kind="timeout",
            flags={
                "resolutionTrace": {
                    "status": "failed",
                    "hops": [
                        {"index": 2, "role": "tld", "server": "192.5.6.30", "rcode": "TIMEOUT", "errorKind": "timeout"},
                        {"index": 2, "role": "tld", "server": "192.5.6.31", "rcode": "TIMEOUT", "errorKind": "timeout"},
                    ],
                    "errors": [],
                    "rawSummary": "tld timeout",
                }
            },
        )
        suspicious = self._suspicious_types(snapshot, ["unreach", "no_service"])
        self.assertEqual(suspicious, {"unreach"})
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="unreach")
        self.assertEqual(verdict.evidence["failureLayer"], "tld")
        self.assertEqual(verdict.evidence["tldAvailabilityLayer"]["mode"], "unreachable")

    def test_tld_server_no_service_attributed_to_first_category(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        snapshot = self._make_observation(
            host,
            records=[],
            rcode="SERVFAIL",
            error_kind="servfail",
            flags={
                "resolutionTrace": {
                    "status": "failed",
                    "hops": [
                        {"index": 2, "role": "tld", "server": "192.5.6.30", "rcode": "SERVFAIL", "errorKind": "servfail"},
                        {"index": 2, "role": "tld", "server": "192.5.6.31", "rcode": "SERVFAIL", "errorKind": "servfail"},
                    ],
                    "errors": [],
                    "rawSummary": "tld servfail",
                }
            },
        )
        suspicious = self._suspicious_types(snapshot, ["unreach", "no_service"])
        self.assertEqual(suspicious, {"no_service"})
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="no_service")
        self.assertEqual(verdict.evidence["failureLayer"], "tld")

    def test_domain_answer_hijack_alerts_on_authoritative_answer_mismatch(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        flags = {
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
                        "answer": ["regression.example.com. 300 IN A 5.6.7.8"],
                        "ns": ["ns1.regression.example.com"],
                        "glueIps": [],
                    }
                ],
                "errors": [],
                "rawSummary": "auth answer hijack",
            }
        }
        snapshot = self._make_observation(host, records=[], flags=flags)
        suspicious = self._suspicious_types(snapshot, ["domain_answer_hijack"])
        self.assertEqual(suspicious, {"domain_answer_hijack"})
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="domain_answer_hijack")
        self.assertEqual(verdict.evidence["answerMismatchTypes"]["A"]["baseline"], ["1.2.3.4"])
        self.assertIn("5.6.7.8", verdict.evidence["answerMismatchTypes"]["A"]["observed"])

    def test_domain_answer_hijack_normal_when_authoritative_answer_matches(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        flags = {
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
                        "answer": ["regression.example.com. 300 IN A 1.2.3.4"],
                        "ns": [],
                        "glueIps": [],
                    }
                ],
                "errors": [],
                "rawSummary": "auth answer normal",
            },
            "reverseDnsValidation": {"available": True, "items": [], "mismatchCount": 0},
            "multiProbeConsensus": {"available": True, "nodeCount": 2, "consensus": "agree", "nodes": []},
        }
        snapshot = self._make_observation(host, records=[], flags=flags)
        self.assertEqual(self._suspicious_types(snapshot, ["domain_answer_hijack"]), set())
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="domain_answer_hijack")
        self.assertTrue(verdict.evidence["reverseDnsValidation"]["available"])
        self.assertTrue(verdict.evidence["multiProbeConsensus"]["available"])

    def test_domain_answer_hijack_detects_registration_tamper(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        DnsTrustRegistrationBaseline.objects.create(
            environment="prod",
            domain="regression.example.com",
            registrar="Old Registrar",
            statuses_text=json.dumps(["ok"]),
            ns_names_text=json.dumps(["ns1.regression.example.com"]),
            enabled=True,
        )
        snapshot = self._make_observation(
            host,
            records=[],
            flags={
                "registrationInfo": {
                    "available": True,
                    "domain": "regression.example.com",
                    "registrar": "New Registrar",
                    "statuses": ["clientHold"],
                    "nsNames": ["ns1.evil.example"],
                    "expiresAt": "",
                }
            },
        )
        self.assertEqual(self._suspicious_types(snapshot, ["domain_answer_hijack"]), {"domain_answer_hijack"})
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="domain_answer_hijack")
        self.assertTrue(verdict.evidence["registrationCheck"]["tampered"])
        self.assertIn("registrar_changed", verdict.evidence["registrationCheck"]["reasons"])

    def test_ns_name_hijack_scenario_alerts(self):
        host = self._make_host([("regression.example.com", "NS", "ns1.regression.example.com.")])
        flags = {
            "resolutionTrace": {
                "status": "complete",
                "terminalNs": ["ns1.evil.example"],
                "terminalIps": [],
                "hops": [],
                "errors": [],
                "rawSummary": "status=complete",
            }
        }
        snapshot = self._make_observation(
            host,
            records=[
                self._record(1, host.domain.domain, "NS", host.domain.domain, "NS", "ns1.evil.example."),
            ],
            flags=flags,
        )
        suspicious = self._suspicious_types(snapshot, ["ns_name_hijack"])
        self.assertEqual(suspicious, {"ns_name_hijack"})

    def test_ns_name_hijack_not_attributed_when_trace_matches_baseline(self):
        host = self._make_host([("regression.example.com", "NS", "ns1.regression.example.com.")])
        flags = {
            "resolutionTrace": {
                "status": "complete",
                "terminalNs": ["ns1.regression.example.com"],
                "terminalIps": [],
                "hops": [],
                "errors": [],
                "rawSummary": "status=complete",
            }
        }
        snapshot = self._make_observation(
            host,
            records=[self._record(1, host.domain.domain, "NS", host.domain.domain, "NS", "ns1.evil.example.")],
            flags=flags,
        )
        self.assertEqual(self._suspicious_types(snapshot, ["ns_name_hijack"]), set())
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="ns_name_hijack")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_NORMAL)
        self.assertEqual(verdict.evidence["nsLayer"]["traceTerminalNs"], ["ns1.regression.example.com"])

    def test_ns_name_hijack_falls_back_to_recursive_ns_when_trace_missing(self):
        host = self._make_host([("regression.example.com", "NS", "ns1.regression.example.com.")])
        snapshot = self._make_observation(
            host,
            records=[self._record(1, host.domain.domain, "NS", host.domain.domain, "NS", "ns1.evil.example.")],
        )
        self.assertEqual(self._suspicious_types(snapshot, ["ns_name_hijack"]), {"ns_name_hijack"})
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="ns_name_hijack")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_SUSPICIOUS)
        self.assertIn("递归返回的 NS 名称", verdict.summary_message)

    def test_ns_ip_hijack_scenario_alerts(self):
        host = self._make_host([
            ("regression.example.com", "NS", "ns1.regression.example.com."),
            ("ns1.regression.example.com", "A", "1.1.1.1"),
        ])
        flags = {
            "resolutionTrace": {
                "status": "complete",
                "terminalNs": ["ns1.regression.example.com"],
                "terminalIps": ["2.2.2.2"],
                "hops": [],
                "errors": [],
                "rawSummary": "status=complete",
            }
        }
        snapshot = self._make_observation(
            host,
            records=[
                self._record(1, host.domain.domain, "NS", host.domain.domain, "NS", "ns1.regression.example.com."),
                self._record(2, "ns1.regression.example.com", "A", "ns1.regression.example.com", "A", "2.2.2.2", section="additional"),
            ],
            flags=flags,
        )
        suspicious = self._suspicious_types(snapshot, ["ns_ip_hijack"])
        self.assertEqual(suspicious, {"ns_ip_hijack"})

    def test_ns_ip_hijack_not_attributed_when_trace_matches_baseline(self):
        host = self._make_host([
            ("regression.example.com", "NS", "ns1.regression.example.com."),
            ("ns1.regression.example.com", "A", "1.1.1.1"),
        ])
        flags = {
            "resolutionTrace": {
                "status": "complete",
                "terminalNs": ["ns1.regression.example.com"],
                "terminalIps": ["1.1.1.1"],
                "hops": [],
                "errors": [],
                "rawSummary": "status=complete",
            }
        }
        snapshot = self._make_observation(
            host,
            records=[
                self._record(1, host.domain.domain, "NS", host.domain.domain, "NS", "ns1.regression.example.com."),
                self._record(2, "ns1.regression.example.com", "A", "ns1.regression.example.com", "A", "2.2.2.2", section="additional"),
            ],
            flags=flags,
        )
        self.assertEqual(self._suspicious_types(snapshot, ["ns_ip_hijack"]), set())
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="ns_ip_hijack")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_NORMAL)
        self.assertEqual(verdict.evidence["nsLayer"]["traceTerminalIps"], ["1.1.1.1"])

    def test_ns_ip_hijack_falls_back_to_recursive_glue_when_trace_missing(self):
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
        self.assertEqual(self._suspicious_types(snapshot, ["ns_ip_hijack"]), {"ns_ip_hijack"})
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="ns_ip_hijack")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_SUSPICIOUS)
        self.assertIn("递归返回的 NS 地址", verdict.summary_message)

    def test_refused_scenario_alerts(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        snapshot = self._make_observation(
            host, records=[], rcode="REFUSED",
            flags={"resolutionTrace": self._tld_trace("refused")},
        )
        self.assertEqual(self._suspicious_types(snapshot, ["refused"]), {"refused"})

    def test_empty_answer_scenario_alerts(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        snapshot = self._make_observation(
            host, records=[], rcode="NOERROR",
            flags={"resolutionTrace": self._tld_trace("empty_referral")},
        )
        self.assertEqual(self._suspicious_types(snapshot, ["empty_answer"]), {"empty_answer"})

    def test_record_deletion_not_attributed_to_tld_when_delegation_ok(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        snapshot = self._make_observation(
            host, records=[], rcode="NXDOMAIN",
            flags={"resolutionTrace": self._tld_trace("delegation_ok")},
        )
        self.assertEqual(self._suspicious_types(snapshot, ["record_deletion"]), set())
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="record_deletion")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_NORMAL)
        self.assertEqual(verdict.evidence["tldLayer"]["mode"], "delegation_ok")

    def test_tld_risk_requires_tld_trace_evidence(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        snapshot = self._make_observation(host, records=[], rcode="NXDOMAIN")
        self.assertEqual(self._suspicious_types(snapshot, ["record_deletion"]), set())
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="record_deletion")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_INSUFFICIENT_EVIDENCE)
        self.assertEqual(verdict.evidence["insufficientReason"], "missing_tld_trace")

    def test_no_service_scenario_alerts_only_for_baseline_required_type(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        flags = {
            "stepOutcomes": [{"record_type": "A", "success": False, "error_kind": "servfail"}],
            "resolutionTrace": self._root_servfail_trace(),
        }
        snapshot = self._make_observation(host, records=[], rcode="SERVFAIL", error_kind="servfail", flags=flags)
        self.assertEqual(self._suspicious_types(snapshot, ["no_service"]), {"no_service"})

    def test_unreach_scenario_alerts(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        snapshot = self._make_observation(
            host, records=[], rcode="TIMEOUT", error_kind="timeout",
            flags={"resolutionTrace": self._root_timeout_trace()},
        )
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

    def test_missing_required_record_type_alerts_missing_record(self):
        host = self._make_host([
            ("regression.example.com", "A", "1.2.3.4"),
            ("regression.example.com", "MX", "10 mail.regression.example.com"),
        ])
        snapshot = self._make_observation(
            host,
            records=[self._record(1, host.fqdn, "A", host.fqdn, "A", "1.2.3.4")],
        )
        suspicious = self._suspicious_types(snapshot, ["missing_record"])
        self.assertEqual(suspicious, {"missing_record"})
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="missing_record")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_SUSPICIOUS)
        self.assertIn("MX", [item["rrtype"] for item in verdict.evidence["missingTypes"]])

    def test_single_public_ip_value_change_alerts_record_value_drift(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        snapshot = self._make_observation(
            host,
            records=[self._record(1, host.fqdn, "A", host.fqdn, "A", "5.6.7.8")],
        )
        suspicious = self._suspicious_types(snapshot, ["record_value_drift"])
        self.assertEqual(suspicious, {"record_value_drift"})
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="record_value_drift")
        drift = verdict.evidence["valueDrifts"]["A"]
        self.assertEqual(drift["baseline"], ["1.2.3.4"])
        self.assertEqual(drift["observed"], ["5.6.7.8"])
        self.assertEqual(drift["added"], ["5.6.7.8"])
        self.assertEqual(drift["removed"], ["1.2.3.4"])

    def test_confirmed_failure_marker_is_required_when_recovered(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        flags = {
            "failureConfirmation": {"attempted": True, "allFailed": False, "outcomes": [{"resolver": "8.8.8.8", "success": True}]},
            "resolutionTrace": self._root_timeout_trace(),
        }
        snapshot = self._make_observation(host, records=[], rcode="TIMEOUT", error_kind="timeout", flags=flags)
        suspicious = self._suspicious_types(snapshot, ["unreach"])
        self.assertEqual(suspicious, set())
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="unreach")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_NORMAL)
        self.assertIn("复核重试已恢复", verdict.summary_message)

    def test_confirmed_failure_marker_alerts_when_all_confirmations_fail(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        flags = {
            "failureConfirmation": {"attempted": True, "allFailed": True, "outcomes": [{"resolver": "8.8.8.8", "success": False}, {"resolver": "223.5.5.5", "success": False}]},
            "resolutionTrace": self._root_timeout_trace(),
        }
        snapshot = self._make_observation(host, records=[], rcode="TIMEOUT", error_kind="timeout", flags=flags)
        suspicious = self._suspicious_types(snapshot, ["unreach"])
        self.assertEqual(suspicious, {"unreach"})

    def test_unreach_not_attributed_to_root_when_root_hop_succeeds(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        flags = {
            "resolutionTrace": {
                "status": "partial",
                "hops": [
                    {"index": 1, "role": "root", "server": "198.41.0.4", "rcode": "NOERROR", "errorKind": ""},
                    {"index": 3, "role": "auth", "server": "1.1.1.53", "rcode": "TIMEOUT", "errorKind": "timeout"},
                ],
                "errors": [{"hop": 3, "role": "auth", "server": "1.1.1.53", "type": "timeout"}],
                "rawSummary": "auth timeout",
            }
        }
        snapshot = self._make_observation(host, records=[], rcode="TIMEOUT", error_kind="timeout", flags=flags)
        suspicious = self._suspicious_types(snapshot, ["unreach"])
        self.assertEqual(suspicious, set())
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="unreach")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_NORMAL)
        self.assertEqual(verdict.evidence["rootLayer"]["rootSuccessCount"], 1)

    def test_root_risk_without_root_trace_falls_back_to_normal(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        snapshot = self._make_observation(host, records=[], rcode="TIMEOUT", error_kind="timeout")
        self.assertEqual(self._suspicious_types(snapshot, ["unreach"]), set())
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="unreach")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_NORMAL)
        self.assertEqual(verdict.evidence["fallbackReason"], "missing_root_trace")

    def test_root_risk_requires_multiple_root_servers_failed(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        flags = {
            "resolutionTrace": {
                "status": "failed",
                "hops": [{"index": 1, "role": "root", "server": "198.41.0.4", "rcode": "TIMEOUT", "errorKind": "timeout"}],
                "errors": [{"hop": 1, "role": "root", "server": "198.41.0.4", "type": "timeout"}],
                "rawSummary": "single root timeout",
            }
        }
        snapshot = self._make_observation(host, records=[], rcode="TIMEOUT", error_kind="timeout", flags=flags)
        self.assertEqual(self._suspicious_types(snapshot, ["unreach"]), set())
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="unreach")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_NORMAL)
        self.assertEqual(verdict.evidence["fallbackReason"], "insufficient_root_servers")

    def test_root_service_probe_detects_root_failure_even_if_primary_succeeds(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        flags = {
            "rootServiceProbe": {
                "available": True,
                "evaluable": True,
                "serverCount": 2,
                "successCount": 0,
                "failureCount": 2,
                "allFailed": True,
                "failureMode": "timeout",
                "outcomes": [
                    {"server": "198.41.0.4", "success": False, "rcode": "TIMEOUT", "errorKind": "timeout"},
                    {"server": "199.9.14.201", "success": False, "rcode": "TIMEOUT", "errorKind": "timeout"},
                ],
            }
        }
        snapshot = self._make_observation(
            host,
            records=[self._record(1, host.fqdn, "A", host.fqdn, "A", "1.2.3.4")],
            flags=flags,
        )
        suspicious = self._suspicious_types(snapshot, ["unreach"])
        self.assertEqual(suspicious, {"unreach"})
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="unreach")
        self.assertEqual(verdict.evidence["rootLayer"]["source"], "rootServiceProbe")
        self.assertIn("root_service_probe", verdict.evidence["supportingSources"])

    def test_root_service_probe_success_prevents_root_attribution(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        flags = {
            "rootServiceProbe": {
                "available": True,
                "evaluable": True,
                "serverCount": 2,
                "successCount": 1,
                "failureCount": 1,
                "allFailed": False,
                "failureMode": "",
                "outcomes": [
                    {"server": "198.41.0.4", "success": True, "rcode": "NOERROR", "errorKind": ""},
                    {"server": "199.9.14.201", "success": False, "rcode": "TIMEOUT", "errorKind": "timeout"},
                ],
            }
        }
        snapshot = self._make_observation(
            host,
            records=[self._record(1, host.fqdn, "A", host.fqdn, "A", "1.2.3.4")],
            flags=flags,
        )
        self.assertEqual(self._suspicious_types(snapshot, ["unreach"]), set())

    def test_tld_risk_conflict_across_resolvers_is_insufficient_evidence(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        flags = {
            "resolutionTrace": self._tld_trace("nxdomain"),
            "resultConfirmation": {
                "attempted": True,
                "outcomes": [
                    {"resolver": "8.8.8.8", "success": True, "rcode": "NOERROR", "answer_count": 1},
                ],
            },
        }
        snapshot = self._make_observation(host, records=[], rcode="NXDOMAIN", flags=flags)
        self.assertEqual(self._suspicious_types(snapshot, ["record_deletion"]), set())
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="record_deletion")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_INSUFFICIENT_EVIDENCE)
        self.assertEqual(verdict.evidence["insufficientReason"], "resolver_view_conflict")
        self.assertEqual(verdict.evidence["resolverConfirmation"]["state"], "conflict")

    def test_historical_normal_variation_tolerates_ns_and_glue_rotation(self):
        from dnsrisk.models import DnsBatchScanJob, DnsBatchScanResult, DnsObservationRecord, DnsObservationSnapshot

        host = self._make_host([
            ("regression.example.com", "NS", "ns1.regression.example.com."),
            ("ns1.regression.example.com", "A", "1.1.1.1"),
        ])
        prior_snapshot = DnsObservationSnapshot.objects.create(
            host=host,
            fqdn="regression.example.com",
            zone_domain="regression.example.com",
            status="success",
            rcode="NOERROR",
        )
        for rrtype, rrname, rrvalue, section in (
            ("NS", "regression.example.com", "ns2.regression.example.com.", "authority"),
            ("A", "ns2.regression.example.com", "2.2.2.2", "additional"),
        ):
            DnsObservationRecord.objects.create(
                snapshot=prior_snapshot,
                step_index=1,
                repeat_index=1,
                query_name=rrname,
                query_type=rrtype,
                section=section,
                rrname=rrname,
                rrtype=rrtype,
                rrvalue=rrvalue,
                ttl=300,
            )
        job = DnsBatchScanJob.objects.create(environment="prod", status="completed")
        DnsBatchScanResult.objects.create(job=job, domain=host.domain, host=host, snapshot=prior_snapshot, status="normal")
        flags = {
            "resolutionTrace": {
                "status": "complete",
                "terminalNs": ["ns2.regression.example.com"],
                "terminalIps": ["2.2.2.2"],
                "hops": [],
                "errors": [],
                "rawSummary": "historical normal variation",
            }
        }
        snapshot = self._make_observation(
            host,
            records=[
                self._record(1, host.domain.domain, "NS", host.domain.domain, "NS", "ns2.regression.example.com."),
                self._record(2, "ns2.regression.example.com", "A", "ns2.regression.example.com", "A", "2.2.2.2", section="additional"),
            ],
            flags=flags,
        )
        suspicious = self._suspicious_types(snapshot, ["ns_name_hijack", "ns_ip_hijack"])
        self.assertEqual(suspicious, set())
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="ns_name_hijack")
        self.assertTrue(verdict.evidence["historicalVariation"]["available"])

    def test_common_evidence_includes_dnssec_and_supporting_sources(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        flags = {
            "resolutionTrace": self._root_timeout_trace(),
            "dnssecValidation": {"status": "invalid", "reasons": ["ds_dnskey_mismatch"]},
        }
        snapshot = self._make_observation(host, records=[], rcode="TIMEOUT", error_kind="timeout", flags=flags)
        self.assertEqual(self._suspicious_types(snapshot, ["unreach"]), {"unreach"})
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="unreach")
        self.assertEqual(verdict.evidence["dnssecValidation"]["status"], "invalid")
        self.assertIn("dnssec", verdict.evidence["supportingSources"])

    def test_missing_baseline_uses_baseline_free_judgement_not_insufficient_baseline(self):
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
            self.assertNotEqual(verdict.status, DnsRiskVerdictLatest.STATUS_INSUFFICIENT_BASELINE)
            self.assertFalse(verdict.evidence.get("baselineInsufficient"))

    def test_lab_missing_baseline_uses_baseline_free_judgement_not_insufficient_baseline(self):
        host = self._make_host([], env="lab")
        snapshot = self._make_observation(
            host,
            records=[self._record(1, host.fqdn, "A", host.fqdn, "A", "1.2.3.4")],
        )
        from dnsrisk.risk_rules import evaluate_snapshot

        evaluate_snapshot(snapshot, allowed_risks=["unreach", "no_service", "ns_name_hijack", "ns_ip_hijack", "domain_answer_hijack"])
        for risk_type in ("unreach", "no_service", "ns_name_hijack", "ns_ip_hijack", "domain_answer_hijack"):
            verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type=risk_type)
            self.assertNotEqual(verdict.status, DnsRiskVerdictLatest.STATUS_INSUFFICIENT_BASELINE)
            self.assertFalse(verdict.evidence.get("baselineInsufficient"))
            self.assertEqual(verdict.evidence.get("evaluationMode"), "baseline_free")

    def _baseline_free_trace(self, tld_ns=None, auth_ns=None, auth_ip="2.2.2.2", auth_answer_ip=None):
        tld_ns = tld_ns or ["ns1.good.example"]
        auth_ns = auth_ns or tld_ns
        answer = ["regression.example.com. 300 IN A %s" % (auth_answer_ip or auth_ip)]
        return {
            "status": "complete",
            "hops": [
                {"index": 1, "role": "root", "server": "198.41.0.4", "rcode": "NOERROR", "errorKind": "", "ns": ["a.gtld-servers.net"], "glueIps": ["192.5.6.30"]},
                {"index": 2, "role": "tld", "server": "192.5.6.30", "rcode": "NOERROR", "errorKind": "", "ns": list(tld_ns), "glueIps": ["1.1.1.53"]},
                {"index": 3, "role": "auth", "server": auth_ip, "rcode": "NOERROR", "errorKind": "", "answerNs": list(auth_ns), "answer": answer, "flags": {"aa": True}},
            ],
            "terminalNs": list(auth_ns),
            "terminalIps": [auth_ip],
            "errors": [],
            "rawSummary": "baseline free trace",
        }

    def test_baseline_free_root_unreach_and_no_service_detected_by_root_probe(self):
        host = self._make_host([])
        unreach_flags = {
            "rootServiceProbe": {
                "available": True, "evaluable": True, "source": "rootServiceProbe",
                "serverCount": 2, "successCount": 0, "failureCount": 2,
                "allFailed": True, "failureMode": "timeout",
                "outcomes": [
                    {"server": "198.41.0.4", "success": False, "errorKind": "timeout", "rcode": "TIMEOUT"},
                    {"server": "199.9.14.201", "success": False, "errorKind": "timeout", "rcode": "TIMEOUT"},
                ],
            }
        }
        snapshot = self._make_observation(
            host,
            records=[self._record(1, host.fqdn, "A", host.fqdn, "A", "1.2.3.4")],
            flags=unreach_flags,
        )
        self.assertEqual(self._suspicious_types(snapshot, ["unreach", "no_service"]), {"unreach"})
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="unreach")
        self.assertEqual(verdict.evidence["evaluationMode"], "baseline_free")

        host2 = self._make_host([], fqdn="noservice.example.com")
        service_flags = {
            "rootServiceProbe": {
                "available": True, "evaluable": True, "source": "rootServiceProbe",
                "serverCount": 2, "successCount": 0, "failureCount": 2,
                "allFailed": True, "failureMode": "service_error",
                "outcomes": [
                    {"server": "198.41.0.4", "success": False, "errorKind": "servfail", "rcode": "SERVFAIL"},
                    {"server": "199.9.14.201", "success": False, "errorKind": "servfail", "rcode": "SERVFAIL"},
                ],
            }
        }
        snapshot2 = self._make_observation(
            host2,
            records=[self._record(1, host2.fqdn, "A", host2.fqdn, "A", "1.2.3.4")],
            rcode="SERVFAIL", error_kind="servfail", flags=service_flags,
        )
        self.assertEqual(self._suspicious_types(snapshot2, ["unreach", "no_service"]), {"no_service"})

    def test_baseline_free_ns_and_answer_consistency_checks(self):
        host = self._make_host([])
        # 上级委派 NS 与权威自报 NS 不一致 -> 无基线 NS 名称劫持兜底判定
        snapshot = self._make_observation(
            host,
            records=[self._record(1, host.fqdn, "A", host.fqdn, "A", "1.2.3.4")],
            flags={"resolutionTrace": self._baseline_free_trace(tld_ns=["ns1.good.example"], auth_ns=["ns1.evil.example"], auth_ip="2.2.2.2")},
        )
        suspicious = self._suspicious_types(snapshot, ["ns_name_hijack", "ns_ip_hijack", "domain_answer_hijack"])
        self.assertIn("ns_name_hijack", suspicious)

    def test_baseline_free_subdomain_with_child_delegation_is_not_ns_name_hijack(self):
        domain = DnsTrustDomain.objects.create(domain="dns4test.com", environment="prod")
        host = DnsTrustHost.objects.create(
            domain=domain,
            fqdn="www.pn.pinning.dns4test.com",
            baseline_status=DnsTrustHost.STATUS_TRUSTED,
        )
        trace = {
            "status": "failed",
            "terminalNs": ["pinningns.dns4test.com"],
            "terminalIps": [],
            "errors": [],
            "rawSummary": "child zone delegation",
            "hops": [
                {"index": 1, "role": "root", "server": "198.41.0.4", "rcode": "NOERROR", "errorKind": "", "ns": ["a.gtld-servers.net"], "glueIps": ["192.5.6.30"]},
                {"index": 2, "role": "tld", "server": "192.5.6.30", "rcode": "NOERROR", "errorKind": "", "ns": ["dns9.hichina.com", "dns10.hichina.com"], "glueIps": ["120.76.107.42"]},
                {"index": 3, "role": "auth", "server": "120.76.107.42", "rcode": "NOERROR", "errorKind": "", "ns": ["pinningns.dns4test.com"], "answerNs": [], "glueIps": ["150.109.108.87"], "answer": [], "flags": {"aa": False}},
                {"index": 4, "role": "auth", "server": "150.109.108.87", "rcode": "TIMEOUT", "errorKind": "timeout", "ns": [], "glueIps": []},
            ],
        }
        snapshot = self._make_observation(
            host,
            records=[self._record(1, host.fqdn, "A", host.fqdn, "A", "43.159.197.154")],
            flags={"resolutionTrace": trace},
        )
        suspicious = self._suspicious_types(snapshot, ["ns_name_hijack", "ns_ip_hijack"])
        self.assertEqual(suspicious, set())

    def test_baseline_free_answer_mismatch_between_resolver_and_authority_is_hijack(self):
        host = self._make_host([])
        trace = self._baseline_free_trace(auth_ip="2.2.2.2", auth_answer_ip="5.6.7.8")
        snapshot = self._make_observation(
            host,
            records=[self._record(1, host.fqdn, "A", host.fqdn, "A", "1.2.3.4")],
            flags={"resolutionTrace": trace},
        )
        suspicious = self._suspicious_types(snapshot, ["domain_answer_hijack"])
        self.assertEqual(suspicious, {"domain_answer_hijack"})
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="domain_answer_hijack")
        self.assertEqual(verdict.evidence["evaluationMode"], "baseline_free")
        self.assertIn("A", verdict.evidence["baselineFreeAnswerMismatchTypes"])

    def test_delegation_chain_ns_change_detected_against_baseline(self):
        domain = DnsTrustDomain.objects.create(domain="dns4test.com", environment="prod")
        host = DnsTrustHost.objects.create(
            domain=domain,
            fqdn="www.pn.pinning.dns4test.com",
            baseline_status=DnsTrustHost.STATUS_TRUSTED,
        )
        DnsTrustRecordBaseline.objects.create(
            host=host, section="answer", rrname=host.fqdn, rrtype="A", rrvalue="43.159.197.154", ttl_min=300, ttl_max=300
        )
        DnsTrustRecordBaseline.objects.create(
            host=host,
            section="authority",
            rrname="pn.pinning.dns4test.com",
            rrtype="NS",
            rrvalue="ns1.pn.pinning.dns4test.com",
            ttl_min=300,
            ttl_max=300,
        )
        DnsTrustRecordBaseline.objects.create(
            host=host,
            section="additional",
            rrname="ns1.pn.pinning.dns4test.com",
            rrtype="A",
            rrvalue="43.159.197.154",
            ttl_min=300,
            ttl_max=300,
        )
        snapshot = self._make_observation(
            host,
            records=[self._record(1, host.fqdn, "A", host.fqdn, "A", "43.159.197.154")],
            flags={
                "delegationChain": [
                    {
                        "zone": "pn.pinning.dns4test.com",
                        "nsNames": ["ns2.pn.pinning.dns4test.com"],
                        "glueIps": ["101.32.184.111"],
                        "glueMap": {"ns2.pn.pinning.dns4test.com": ["101.32.184.111"]},
                    }
                ]
            },
        )
        suspicious = self._suspicious_types(snapshot, ["ns_name_hijack", "ns_ip_hijack"])
        self.assertIn("ns_name_hijack", suspicious)
        self.assertIn("ns_ip_hijack", suspicious)
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="ns_name_hijack")
        mismatches = verdict.evidence["delegationChainComparison"]["nsMismatches"]
        self.assertEqual(mismatches[0]["zone"], "pn.pinning.dns4test.com")
        self.assertEqual(mismatches[0]["baselineNs"], ["ns1.pn.pinning.dns4test.com"])
        self.assertEqual(mismatches[0]["observedNs"], ["ns2.pn.pinning.dns4test.com"])

    def test_missing_trace_falls_back_to_recursive_answer_baseline(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        snapshot = self._make_observation(
            host,
            records=[self._record(1, host.fqdn, "A", host.fqdn, "A", "1.2.3.4")],
        )
        from dnsrisk.risk_rules import evaluate_snapshot

        evaluate_snapshot(snapshot, allowed_risks=["domain_answer_hijack"])
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="domain_answer_hijack")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_NORMAL)
        self.assertEqual(verdict.evidence.get("evaluationMode"), "baseline_comparison_recursive_fallback")
        self.assertIn("recursive_answer_vs_baseline", verdict.evidence.get("fallbackMethods") or [])
        self.assertEqual(verdict.evidence.get("recursiveBaselineMismatchTypes"), {})

    def test_missing_trace_and_missing_recursive_record_marks_answer_hijack(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        snapshot = self._make_observation(host, records=[])
        from dnsrisk.risk_rules import evaluate_snapshot

        evaluate_snapshot(snapshot, allowed_risks=["domain_answer_hijack"])
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="domain_answer_hijack")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_SUSPICIOUS)
        self.assertIn("__missing__", verdict.evidence.get("recursiveBaselineMismatchTypes"))

    def test_missing_trace_recursive_answer_mismatch_with_baseline_is_hijack(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4")])
        snapshot = self._make_observation(
            host,
            records=[self._record(1, host.fqdn, "A", host.fqdn, "A", "5.6.7.8")],
        )
        from dnsrisk.risk_rules import evaluate_snapshot

        evaluate_snapshot(snapshot, allowed_risks=["domain_answer_hijack"])
        verdict = DnsRiskVerdictLatest.objects.get(host=host, risk_type="domain_answer_hijack")
        self.assertEqual(verdict.status, DnsRiskVerdictLatest.STATUS_SUSPICIOUS)
        self.assertIn("A", verdict.evidence.get("recursiveBaselineMismatchTypes"))

    def test_timeout_does_not_also_trigger_missing_record(self):
        host = self._make_host([("regression.example.com", "A", "1.2.3.4"), ("regression.example.com", "MX", "10 mail.regression.example.com")])
        snapshot = self._make_observation(
            host, records=[], rcode="TIMEOUT", error_kind="timeout",
            flags={"resolutionTrace": self._root_timeout_trace()},
        )
        suspicious = self._suspicious_types(snapshot, ["unreach", "missing_record", "record_value_drift"])
        self.assertEqual(suspicious, {"unreach"})

    def test_public_batch_scope_only_core_risks(self):
        from dnsrisk.risk_rules import CORE_BATCH_RISKS, CORE_RISK_GROUPS, STABLE_BATCH_RISKS, build_method_catalog

        self.assertEqual(len(CORE_RISK_GROUPS), 3)
        self.assertEqual(
            STABLE_BATCH_RISKS,
            ["unreach", "no_service", "tld_deleted", "tld_tampered", "ns_name_hijack", "ns_ip_hijack", "domain_answer_hijack"],
        )
        self.assertEqual(CORE_BATCH_RISKS, STABLE_BATCH_RISKS)
        self.assertEqual(
            {item["code"] for item in build_method_catalog()},
            {
                "root_tld_delegation_validation",
                "availability_baseline_validation",
                "authority_chain_integrity",
                "authority_answer_integrity",
                "registration_information_validation",
                "reverse_dns_validation",
                "multi_probe_consensus",
                "ttl_path_hijack_detection",
                "edns_error_reporting_validation",
                "root_mirror_identification",
                "dns_service_quality_evaluation",
                "dns_traffic_anomaly_detection",
                "passive_measurement_fusion",
            },
        )

    def test_default_observation_does_not_create_non_core_verdicts(self):
        from dnsrisk.services import record_dns_observation

        host = self._make_host([
            ("regression.example.com", "A", "1.2.3.4"),
            ("regression.example.com", "MX", "10 mail.regression.example.com"),
        ])
        record_dns_observation(
            None,
            {
                "fqdn": host.fqdn,
                "zone_domain": host.domain.domain,
                "resolver_ip": "223.5.5.5",
                "compare_with_trust": True,
                "status": "success",
                "rcode": "NOERROR",
                "query_plan": [],
                "flags": {},
                "ns_name_list": [],
                "ns_glue_ip_list": [],
                "unique_ip_set": ["1.2.3.4"],
                "records": [self._record(1, host.fqdn, "A", host.fqdn, "A", "1.2.3.4")],
            },
            host=host,
        )
        verdict_types = set(DnsRiskVerdictLatest.objects.filter(host=host).values_list("risk_type", flat=True))
        self.assertTrue(verdict_types)
        self.assertTrue(verdict_types.issubset(set(["unreach", "no_service", "tld_deleted", "tld_tampered", "ns_name_hijack", "ns_ip_hijack", "domain_answer_hijack"])))
        self.assertNotIn("missing_record", verdict_types)
        self.assertNotIn("record_value_drift", verdict_types)


class RiskFeedbackTests(TestCase):
    def test_feedback_and_rule_quality_metrics(self):
        from dnsrisk.models import DnsRiskVerdictLatest, DnsTrustDomain, DnsTrustHost

        domain = DnsTrustDomain.objects.create(domain="feedback.example.com", environment="prod")
        host = DnsTrustHost.objects.create(domain=domain, fqdn="feedback.example.com")
        verdict = DnsRiskVerdictLatest.objects.create(
            host=host,
            risk_type="tld_deleted",
            status=DnsRiskVerdictLatest.STATUS_SUSPICIOUS,
            severity="high",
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
        submit_risk_feedback(host_id=host.id, risk_type="tld_tampered", label="false_negative", note="漏报回归样本")

        stats = get_rule_quality_stats(environment="prod", days=30)
        self.assertEqual(stats["byRiskType"]["tld_deleted"]["falsePositive"], 1)
        self.assertEqual(stats["byRiskType"]["ns_name_hijack"]["confirmed"], 1)
        self.assertEqual(stats["byRiskType"]["ns_name_hijack"]["precision"], 1.0)
        self.assertEqual(stats["byRiskType"]["tld_tampered"]["falseNegative"], 1)
        self.assertEqual(stats["summary"]["falsePositive"], 1)
        self.assertEqual(stats["summary"]["confirmed"], 1)
        self.assertEqual(stats["summary"]["falseNegative"], 1)

    def test_scan_query_plan_includes_baseline_extra_record_types(self):
        from dnsrisk.services import build_batch_scan_query_plan
        from dnsrisk.models import DnsTrustDomain, DnsTrustHost, DnsTrustRecordBaseline

        domain = DnsTrustDomain.objects.create(domain="extra-type.example.com", environment="prod")
        host = DnsTrustHost.objects.create(domain=domain, fqdn="www.extra-type.example.com", baseline_status=DnsTrustHost.STATUS_TRUSTED)
        DnsTrustRecordBaseline.objects.create(
            host=host, section="answer", rrname=host.fqdn, rrtype="MX", rrvalue="10 mail.extra-type.example.com", is_required=True
        )
        plan = build_batch_scan_query_plan(host)
        self.assertIn("MX", [item["record_type"] for item in plan])

    def test_find_trust_host_filters_environment(self):
        from dnsrisk.services import find_trust_host

        prod_domain = DnsTrustDomain.objects.create(domain="env-filter.example.com", environment="prod")
        lab_domain = DnsTrustDomain.objects.create(domain="env-filter.example.com", environment="lab")
        DnsTrustHost.objects.create(domain=prod_domain, fqdn="env-filter.example.com", baseline_status=DnsTrustHost.STATUS_TRUSTED)
        lab_host = DnsTrustHost.objects.create(domain=lab_domain, fqdn="env-filter.example.com", baseline_status=DnsTrustHost.STATUS_TRUSTED)
        self.assertNotEqual(find_trust_host("env-filter.example.com", environment="prod").id, lab_host.id)
        self.assertEqual(find_trust_host("env-filter.example.com", environment="lab").id, lab_host.id)

    def test_kpi_does_not_count_insufficient_hosts_as_normal(self):
        from dnsrisk.models import DnsBatchScanJob
        from dnsrisk.services import get_ownership_kpi_payload
        from django.utils import timezone
        import json as _json

        job = DnsBatchScanJob.objects.create(
            environment="prod",
            status=DnsBatchScanJob.STATUS_COMPLETED,
            processed_hosts=2,
            success_hosts=2,
            suspicious_hosts=0,
            error_hosts=0,
            summary_text=_json.dumps({"insufficientBaselineHosts": 1, "insufficientEvidenceHosts": 1}),
            started_at=timezone.now(),
            finished_at=timezone.now(),
        )
        payload = get_ownership_kpi_payload(environment="prod")
        self.assertEqual(payload["recentMeasuredHostCount"], 2)
        self.assertEqual(payload["recentNormalHostCount"], 0)
        self.assertEqual(payload["recentInsufficientBaselineHostCount"], 1)
        self.assertEqual(payload["recentInsufficientEvidenceHostCount"], 1)
        self.assertIsNone(payload["accuracyPercent"])
        self.assertEqual(payload["determinationCoveragePercent"], 0)
