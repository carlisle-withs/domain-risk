import json
from datetime import timedelta
from unittest import mock

from django.db import transaction
from django.test import TestCase
from django.utils import timezone

from dnslab.demo import (
    _midterm_finalize_run,
    create_demo_run,
    create_midterm_review_run,
    execute_midterm_review_run,
    execute_midterm_review_step,
    fire_demo_mutation_event,
    poll_demo_run,
    start_demo_detection,
)
from dnsrisk.models import (
    DnsBatchScanJob,
    DnsBatchScanResult,
    DnsLabDemoMutationEvent,
    DnsLabDemoRun,
    DnsMidtermReviewRound,
    DnsMidtermReviewRun,
    DnsMidtermReviewSample,
    DnsMidtermReviewStepRecord,
    DnsObservationSnapshot,
    DnsOwnershipMonitorProfile,
    DnsTrustDomain,
    DnsTrustHost,
)


def _assignment(domain_name, target_risk):
    return {
        "domain": domain_name,
        "fqdn": "www.%s" % domain_name,
        "role": "web",
        "targetRisk": target_risk,
        "currentRisk": "normal",
    }


class DnsLabDemoFlowTestCase(TestCase):
    def _create_run(self, assignments):
        now = timezone.now()
        return DnsLabDemoRun.objects.create(
            status=DnsLabDemoRun.STATUS_RUNNING,
            seed="demo-seed",
            host_count=len(assignments),
            normal_host_count=0,
            abnormal_hosts_per_risk=1,
            started_at=now - timedelta(minutes=5),
            window_start_at=now - timedelta(minutes=2),
            window_end_at=now + timedelta(minutes=2),
            assignment_text=json.dumps(assignments, ensure_ascii=False),
            meta_text=json.dumps(
                {"selectedHostIds": [int(item.get("selectedHostId") or 0) for item in assignments if item.get("selectedHostId")]},
                ensure_ascii=False,
            ),
            summary_message="演示已启动",
        )

    def _create_host_assignment(self, domain_name, risk_type):
        domain = DnsTrustDomain.objects.create(domain=domain_name, environment=DnsTrustDomain.ENV_LAB)
        host = DnsTrustHost.objects.create(domain=domain, fqdn="www.%s" % domain_name, baseline_status=DnsTrustHost.STATUS_TRUSTED)
        assignment = _assignment(domain_name, risk_type)
        assignment["selectedHostId"] = host.id
        return domain, host, assignment

    def test_create_demo_run_does_not_start_detection_profile(self):
        def upsert(assignments):
            for item in assignments:
                item["selectedHostId"] = item["index"]
            return assignments, [item["selectedHostId"] for item in assignments]

        with mock.patch("dnslab.demo._upsert_demo_trust_objects", side_effect=upsert), mock.patch(
            "dnslab.services.regenerate_artifacts"
        ), mock.patch("dnslab.services.is_running", return_value=False), mock.patch(
            "dnslab.services.append_event"
        ), mock.patch("dnslab.tasks.fire_demo_mutation_event_task.apply_async"), mock.patch(
            "dnslab.tasks.poll_demo_run_task.apply_async"
        ):
            payload = create_demo_run(seed="unit-seed")

        run = DnsLabDemoRun.objects.get(pk=payload["id"])
        self.assertIsNone(run.monitor_profile_id)
        self.assertIsNone(payload["monitorProfileId"])

    def test_fire_demo_mutation_event_persists_state_before_runtime_reload(self):
        assignment = _assignment("demo-video-0001.test", "unreach")
        run = self._create_run([assignment])
        event = DnsLabDemoMutationEvent.objects.create(
            demo_run=run,
            risk_type="unreach",
            sequence_no=1,
            planned_at=timezone.now() - timedelta(seconds=30),
            host_fqdns_text=json.dumps([assignment["fqdn"]], ensure_ascii=False),
        )

        with mock.patch("dnslab.services.regenerate_artifacts"), mock.patch(
            "dnslab.services.is_running", return_value=False
        ), mock.patch("dnslab.services.append_event") as append_event:
            payload = fire_demo_mutation_event(event.id)

        run.refresh_from_db()
        event.refresh_from_db()
        self.assertEqual(payload["firedEventIds"], [event.id])
        self.assertEqual(event.status, DnsLabDemoMutationEvent.STATUS_FIRED)
        self.assertTrue(event.fired_at)
        self.assertEqual(run.assignments[0]["currentRisk"], "unreach")
        self.assertEqual(run.last_error, "")
        append_event.assert_called_once()

    def test_fire_demo_mutation_event_records_runtime_reload_error_without_rollback(self):
        assignment = _assignment("demo-video-0002.test", "refused")
        run = self._create_run([assignment])
        event = DnsLabDemoMutationEvent.objects.create(
            demo_run=run,
            risk_type="refused",
            sequence_no=1,
            planned_at=timezone.now() - timedelta(seconds=30),
            host_fqdns_text=json.dumps([assignment["fqdn"]], ensure_ascii=False),
        )

        with mock.patch("dnslab.services.regenerate_artifacts", side_effect=RuntimeError("resolver reload failed")), mock.patch(
            "dnslab.services.append_event"
        ):
            with self.assertRaises(RuntimeError):
                fire_demo_mutation_event(event.id)

        run.refresh_from_db()
        event.refresh_from_db()
        self.assertEqual(event.status, DnsLabDemoMutationEvent.STATUS_FIRED)
        self.assertEqual(run.assignments[0]["currentRisk"], "refused")
        self.assertIn("resolver reload failed", run.last_error)

    def test_poll_demo_run_backfills_overdue_events(self):
        assignments = [
            _assignment("demo-video-0003.test", "empty_answer"),
            _assignment("demo-video-0004.test", "record_deletion"),
        ]
        run = self._create_run(assignments)
        due_event = DnsLabDemoMutationEvent.objects.create(
            demo_run=run,
            risk_type="empty_answer",
            sequence_no=1,
            planned_at=timezone.now() - timedelta(seconds=30),
            host_fqdns_text=json.dumps([assignments[0]["fqdn"]], ensure_ascii=False),
        )
        DnsLabDemoMutationEvent.objects.create(
            demo_run=run,
            risk_type="record_deletion",
            sequence_no=2,
            planned_at=timezone.now() + timedelta(seconds=60),
            host_fqdns_text=json.dumps([assignments[1]["fqdn"]], ensure_ascii=False),
        )

        with mock.patch("dnslab.services.regenerate_artifacts"), mock.patch(
            "dnslab.services.is_running", return_value=False
        ), mock.patch("dnslab.services.append_event"), mock.patch(
            "dnslab.demo.run_due_monitor_profiles",
            return_value={"triggeredCount": 0, "skippedCount": 1, "failedCount": 0, "triggered": [], "failed": []},
        ) as run_due_monitor_profiles, mock.patch(
            "dnslab.demo.transaction.on_commit", side_effect=lambda callback: callback()
        ), mock.patch("dnslab.tasks.poll_demo_run_task.apply_async") as apply_async:
            payload = poll_demo_run(run.id)

        run.refresh_from_db()
        due_event.refresh_from_db()
        self.assertEqual(due_event.status, DnsLabDemoMutationEvent.STATUS_FIRED)
        self.assertEqual(run.assignments[0]["currentRisk"], "empty_answer")
        self.assertEqual(payload["firedEventIds"], [due_event.id])
        self.assertEqual(payload["status"], DnsLabDemoRun.STATUS_RUNNING)
        run_due_monitor_profiles.assert_not_called()
        apply_async.assert_called_once_with(args=[run.id], countdown=15)

    def test_start_demo_detection_creates_profile_once_and_triggers_first_job(self):
        _domain, _host, assignment = self._create_host_assignment("demo-video-0005.test", "unreach")
        run = self._create_run([assignment])
        job = DnsBatchScanJob.objects.create(environment=DnsTrustDomain.ENV_LAB, total_domains=1, total_hosts=1)

        with mock.patch("dnslab.demo.create_scan_job", return_value=job) as create_scan_job:
            first_payload = start_demo_detection(run.id)
            second_payload = start_demo_detection(run.id)

        run.refresh_from_db()
        self.assertTrue(run.monitor_profile_id)
        self.assertEqual(DnsOwnershipMonitorProfile.objects.filter(name="靶场风险检测 #%s" % run.id).count(), 1)
        self.assertTrue(first_payload["detectionStarted"])
        self.assertTrue(second_payload["detectionStarted"])
        self.assertEqual(create_scan_job.call_count, 1)

    def test_poll_demo_run_marks_overdue_detection_as_failed(self):
        _domain, _host, assignment = self._create_host_assignment("demo-video-0006.test", "refused")
        run = self._create_run([assignment])
        profile = DnsOwnershipMonitorProfile.objects.create(
            name="demo monitor",
            environment=DnsTrustDomain.ENV_LAB,
            enabled=True,
            host_ids_text=json.dumps([assignment["selectedHostId"]]),
        )
        run.monitor_profile = profile
        run.save(update_fields=["monitor_profile", "update_time"])
        event = DnsLabDemoMutationEvent.objects.create(
            demo_run=run,
            risk_type="refused",
            sequence_no=1,
            planned_at=timezone.now() - timedelta(minutes=3),
            fired_at=timezone.now() - timedelta(seconds=121),
            status=DnsLabDemoMutationEvent.STATUS_FIRED,
            host_fqdns_text=json.dumps([assignment["fqdn"]], ensure_ascii=False),
        )

        with mock.patch("dnslab.demo.run_due_monitor_profiles", return_value={"triggeredCount": 0}), mock.patch(
            "dnslab.services.append_event"
        ):
            payload = poll_demo_run(run.id)

        run.refresh_from_db()
        event.refresh_from_db()
        self.assertEqual(event.status, DnsLabDemoMutationEvent.STATUS_FIRED)
        self.assertEqual(run.status, DnsLabDemoRun.STATUS_FAILED)
        self.assertIn("超过 120s", run.last_error)
        self.assertEqual(payload["status"], DnsLabDemoRun.STATUS_FAILED)

    def test_poll_demo_run_marks_completed_after_all_risks_detected(self):
        domain, host, assignment = self._create_host_assignment("demo-video-0007.test", "empty_answer")
        run = self._create_run([assignment])
        profile = DnsOwnershipMonitorProfile.objects.create(
            name="demo monitor",
            environment=DnsTrustDomain.ENV_LAB,
            enabled=True,
            host_ids_text=json.dumps([host.id]),
        )
        run.monitor_profile = profile
        run.save(update_fields=["monitor_profile", "update_time"])
        fired_at = timezone.now() - timedelta(seconds=30)
        DnsLabDemoMutationEvent.objects.create(
            demo_run=run,
            risk_type="empty_answer",
            sequence_no=1,
            planned_at=fired_at,
            fired_at=fired_at,
            status=DnsLabDemoMutationEvent.STATUS_FIRED,
            host_fqdns_text=json.dumps([assignment["fqdn"]], ensure_ascii=False),
        )
        job = DnsBatchScanJob.objects.create(
            environment=DnsTrustDomain.ENV_LAB,
            status=DnsBatchScanJob.STATUS_COMPLETED,
            total_domains=1,
            total_hosts=1,
            processed_hosts=1,
            suspicious_hosts=1,
            filters_text=json.dumps({"monitorProfileId": profile.id}),
        )
        snapshot = DnsObservationSnapshot.objects.create(
            scan_job=job,
            host=host,
            fqdn=host.fqdn,
            zone_domain=domain.domain,
            status=DnsObservationSnapshot.STATUS_SUCCESS,
            rcode="NOERROR",
        )
        DnsBatchScanResult.objects.create(
            job=job,
            domain=domain,
            host=host,
            snapshot=snapshot,
            status=DnsBatchScanResult.STATUS_SUSPICIOUS,
            suspicious_count=1,
            summary_message="发现 empty_answer",
            rcode="NOERROR",
            risk_types_text=json.dumps(["empty_answer"]),
            evidence_text=json.dumps({"verdicts": [{"riskType": "empty_answer", "detectedAt": timezone.now().isoformat()}]}),
        )

        with mock.patch("dnslab.demo.run_due_monitor_profiles", return_value={"triggeredCount": 0}), mock.patch(
            "dnslab.services.append_event"
        ):
            payload = poll_demo_run(run.id)

        run.refresh_from_db()
        profile.refresh_from_db()
        self.assertEqual(run.status, DnsLabDemoRun.STATUS_COMPLETED)
        self.assertFalse(profile.enabled)
        self.assertEqual(payload["status"], DnsLabDemoRun.STATUS_COMPLETED)


class DnsLabMidtermReviewExecutionTestCase(TestCase):
    def _create_midterm_run(self):
        run = DnsMidtermReviewRun.objects.create(
            status=DnsMidtermReviewRun.STATUS_PENDING,
            seed="midterm-seed",
            total_rounds=2,
            total_samples=215,
            summary_message="pending",
        )
        DnsMidtermReviewRound.objects.create(review_run=run, round_no=1, status=DnsMidtermReviewRound.STATUS_PENDING)
        DnsMidtermReviewRound.objects.create(review_run=run, round_no=2, status=DnsMidtermReviewRound.STATUS_PENDING)
        return run

    def test_execute_midterm_review_run_creates_demo_and_reschedules(self):
        run = self._create_midterm_run()
        demo_run = DnsLabDemoRun.objects.create(status=DnsLabDemoRun.STATUS_RUNNING, seed="demo-round-1", summary_message="demo")

        with mock.patch("dnslab.demo.create_demo_run", return_value={"id": demo_run.id}), mock.patch(
            "dnslab.demo._schedule_midterm_review_run"
        ) as schedule_next:
            execute_midterm_review_run(run.id)

        run.refresh_from_db()
        round1 = DnsMidtermReviewRound.objects.get(review_run=run, round_no=1)
        self.assertEqual(run.status, DnsMidtermReviewRun.STATUS_RUNNING)
        self.assertEqual(round1.status, DnsMidtermReviewRound.STATUS_RUNNING)
        self.assertEqual(round1.demo_run_id, demo_run.id)
        schedule_next.assert_called_once_with(run.id)

    def test_execute_midterm_review_run_waits_with_countdown_when_round_not_ready(self):
        run = self._create_midterm_run()
        demo_run = DnsLabDemoRun.objects.create(
            status=DnsLabDemoRun.STATUS_RUNNING,
            seed="demo-round-1",
            summary_message="demo",
        )
        round1 = DnsMidtermReviewRound.objects.get(review_run=run, round_no=1)
        round1.status = DnsMidtermReviewRound.STATUS_RUNNING
        round1.demo_run = demo_run
        round1.started_at = timezone.now()
        round1.save(update_fields=["status", "demo_run", "started_at", "update_time"])

        with mock.patch("dnslab.demo._midterm_fire_demo_events_if_needed", return_value=demo_run), mock.patch(
            "dnslab.demo._midterm_start_demo_detection_if_needed", return_value=demo_run
        ), mock.patch("dnslab.demo.poll_demo_run"), mock.patch(
            "dnslab.demo.build_demo_run_payload",
            return_value={"id": demo_run.id, "status": DnsLabDemoRun.STATUS_RUNNING, "riskTimeline": [{"status": "fired"}]},
        ), mock.patch("dnslab.demo._schedule_midterm_review_run") as schedule_next:
            execute_midterm_review_run(run.id)

        schedule_next.assert_called_once()
        args, kwargs = schedule_next.call_args
        self.assertEqual(args[0], run.id)
        self.assertEqual(kwargs["countdown"], 10)

    def test_execute_midterm_review_run_archives_ready_round_and_schedules_next(self):
        run = self._create_midterm_run()
        demo_run = DnsLabDemoRun.objects.create(status=DnsLabDemoRun.STATUS_COMPLETED, seed="demo-round-1", summary_message="done")
        round1 = DnsMidtermReviewRound.objects.get(review_run=run, round_no=1)
        round1.status = DnsMidtermReviewRound.STATUS_RUNNING
        round1.demo_run = demo_run
        round1.started_at = timezone.now()
        round1.save(update_fields=["status", "demo_run", "started_at", "update_time"])

        with mock.patch("dnslab.demo._midterm_fire_demo_events_if_needed", return_value=demo_run), mock.patch(
            "dnslab.demo._midterm_start_demo_detection_if_needed", return_value=demo_run
        ), mock.patch("dnslab.demo.poll_demo_run"), mock.patch(
            "dnslab.demo.build_demo_run_payload",
            return_value={"id": demo_run.id, "status": DnsLabDemoRun.STATUS_COMPLETED, "riskTimeline": [{"status": "detected"}]},
        ), mock.patch("dnslab.demo._archive_midterm_round_samples") as archive_round, mock.patch(
            "dnslab.demo.finalize_midterm_review_statistics"
        ), mock.patch("dnslab.demo._schedule_midterm_review_run") as schedule_next:
            execute_midterm_review_run(run.id)

        round1.refresh_from_db()
        run.refresh_from_db()
        self.assertEqual(round1.status, DnsMidtermReviewRound.STATUS_COMPLETED)
        self.assertEqual(run.current_round, 1)
        archive_round.assert_called_once()
        schedule_next.assert_called_once_with(run.id)

    def test_execute_midterm_review_step_requires_order(self):
        run = create_midterm_review_run(requested_by=None, auto_start=False)
        with self.assertRaises(RuntimeError):
            execute_midterm_review_step(run.id, 2, executed_by=None)

    def test_execute_midterm_review_step_one_marks_environment_ready(self):
        run = create_midterm_review_run(requested_by=None, auto_start=False)
        with mock.patch(
            "dnslab.demo.get_status_payload",
            return_value={"running": True, "containers": [{"service": "resolver", "state": "running", "health": "healthy"}]},
        ), mock.patch("dnslab.demo.connection.cursor") as cursor_factory:
            cursor = cursor_factory.return_value.__enter__.return_value
            cursor.fetchone.return_value = [timezone.now()]
            payload = execute_midterm_review_step(run.id, 1, executed_by=None)
        self.assertEqual(payload["stepNo"], 1)
        self.assertEqual(payload["status"], DnsMidtermReviewStepRecord.STATUS_COMPLETED)
        self.assertTrue(payload["actualResult"]["environmentReady"])

    def test_execute_midterm_review_step_two_sets_running_and_enqueues_run(self):
        run = create_midterm_review_run(requested_by=None, auto_start=False)
        step1 = DnsMidtermReviewStepRecord.objects.get(review_run=run, step_no=1)
        step1.status = DnsMidtermReviewStepRecord.STATUS_COMPLETED
        step1.finished_at = timezone.now()
        step1.save(update_fields=["status", "finished_at", "update_time"])
        with mock.patch("dnslab.demo._enqueue_midterm_review_run") as enqueue_run:
            payload = execute_midterm_review_step(run.id, 2, executed_by=None)
            transaction.on_commit(lambda: None)
        self.assertEqual(payload["stepNo"], 2)
        self.assertEqual(payload["status"], DnsMidtermReviewStepRecord.STATUS_RUNNING)
        enqueue_run.assert_called_once_with(run.id)

    def test_finalize_midterm_review_run_marks_step_two_completed(self):
        run = create_midterm_review_run(requested_by=None, auto_start=False)
        step2 = DnsMidtermReviewStepRecord.objects.get(review_run=run, step_no=2)
        step2.status = DnsMidtermReviewStepRecord.STATUS_RUNNING
        step2.started_at = timezone.now()
        step2.summary_message = "正在执行风险注入与自动评审"
        step2.execution_count = 1
        step2.save(update_fields=["status", "started_at", "summary_message", "execution_count", "update_time"])

        for sample in DnsMidtermReviewSample.objects.filter(review_run=run, sample_kind=DnsMidtermReviewSample.KIND_POSITIVE)[:3]:
            sample.outcome = DnsMidtermReviewSample.OUTCOME_TP
            sample.detection_lag_seconds = 60
            sample.save(update_fields=["outcome", "detection_lag_seconds", "update_time"])

        _midterm_finalize_run(run)

        run.refresh_from_db()
        step2.refresh_from_db()
        self.assertEqual(run.status, DnsMidtermReviewRun.STATUS_COMPLETED)
        self.assertEqual(step2.status, DnsMidtermReviewStepRecord.STATUS_COMPLETED)
        self.assertIsNotNone(step2.finished_at)

    def test_build_midterm_review_run_summary_reconciles_stale_running_step_two(self):
        run = create_midterm_review_run(requested_by=None, auto_start=False)
        run.status = DnsMidtermReviewRun.STATUS_COMPLETED
        run.processed_samples = run.total_samples
        run.summary_message = "正式评审实验完成"
        run.save(update_fields=["status", "processed_samples", "summary_message", "update_time"])

        step2 = DnsMidtermReviewStepRecord.objects.get(review_run=run, step_no=2)
        step2.status = DnsMidtermReviewStepRecord.STATUS_RUNNING
        step2.started_at = timezone.now()
        step2.save(update_fields=["status", "started_at", "update_time"])

        summary = build_midterm_review_run_summary(run)
        step2.refresh_from_db()

        self.assertEqual(step2.status, DnsMidtermReviewStepRecord.STATUS_COMPLETED)
        self.assertEqual(summary["stepSummary"]["completed"], 1)
        self.assertEqual(summary["stepSummary"]["running"], 0)

    def test_execute_midterm_review_step_three_reconciles_stale_step_two_before_unlock(self):
        run = create_midterm_review_run(requested_by=None, auto_start=False)

        step1 = DnsMidtermReviewStepRecord.objects.get(review_run=run, step_no=1)
        step1.status = DnsMidtermReviewStepRecord.STATUS_COMPLETED
        step1.finished_at = timezone.now()
        step1.save(update_fields=["status", "finished_at", "update_time"])

        step2 = DnsMidtermReviewStepRecord.objects.get(review_run=run, step_no=2)
        step2.status = DnsMidtermReviewStepRecord.STATUS_RUNNING
        step2.started_at = timezone.now()
        step2.summary_message = "正在执行风险注入与自动评审"
        step2.execution_count = 1
        step2.save(update_fields=["status", "started_at", "summary_message", "execution_count", "update_time"])

        run.status = DnsMidtermReviewRun.STATUS_COMPLETED
        run.processed_samples = run.total_samples
        run.current_round = run.total_rounds
        run.summary_message = "正式评审实验完成"
        run.save(update_fields=["status", "processed_samples", "current_round", "summary_message", "update_time"])

        payload = execute_midterm_review_step(run.id, 3, executed_by=None)

        step2.refresh_from_db()
        self.assertEqual(step2.status, DnsMidtermReviewStepRecord.STATUS_COMPLETED)
        self.assertEqual(payload["stepNo"], 3)
        self.assertEqual(payload["status"], DnsMidtermReviewStepRecord.STATUS_COMPLETED)
