# -*- coding: utf-8 -*-
"""清理旧探测出口版本产生的 DNS 观测历史/证据/基线与候选数据。

默认保留域名、主机、用户和任务头信息，只删除与当前出口版本不一致的：
- 观测快照及其观测记录、方法证据；
- 历史判定、批量扫描结果；
- 历史候选记录/批次；
- 可选：旧版本基线记录与旧版本上级委派基线。

用法：
    python manage.py purge_legacy_dnsrisk_data --dry-run
    python manage.py purge_legacy_dnsrisk_data --purge-legacy-baselines
"""
from django.core.management.base import BaseCommand, CommandError
from django.db import connection

from dnsrisk.egress import get_dnsrisk_egress_version


SNAPSHOT_TABLE = "dnsrisk_observation_snapshot"
OBSERVATION_TABLE = "dnsrisk_observation_record"
METHOD_TABLE = "dnsrisk_observation_method_evidence"
VERDICT_TABLE = "dnsrisk_verdict_latest"
SCAN_RESULT_TABLE = "dnsrisk_batch_scan_result"
CANDIDATE_RECORD_TABLE = "dnsrisk_trust_candidate_record"
CANDIDATE_BATCH_TABLE = "dnsrisk_trust_candidate_batch"
BASELINE_TABLE = "dnsrisk_trust_record_baseline"
DELEGATION_BASELINE_TABLE = "dnsrisk_trust_delegation_baseline"


class Command(BaseCommand):
    help = "清理非当前探测出口版本的 DNS 历史基线/证据数据"

    def add_arguments(self, parser):
        parser.add_argument(
            "--egress-version",
            default="",
            help="目标出口版本，默认读取 settings.DNSRISK_EGRESS_VERSION",
        )
        parser.add_argument("--dry-run", action="store_true", help="只统计将删除的行数，不实际删除")
        parser.add_argument(
            "--purge-legacy-baselines",
            action="store_true",
            help="同时删除旧版本的可信主机基线记录和上级委派基线",
        )

    def _scalar(self, sql, params=None):
        with connection.cursor() as cursor:
            cursor.execute(sql, params or [])
            row = cursor.fetchone()
        return int(row[0] or 0) if row else 0

    def _execute(self, sql, params=None):
        with connection.cursor() as cursor:
            cursor.execute(sql, params or [])
            return max(0, int(cursor.rowcount or 0))

    def handle(self, *args, **options):
        current_version = str(options.get("egress_version") or get_dnsrisk_egress_version() or "").strip()[:64]
        if not current_version:
            raise CommandError("未设置 DNSRISK_EGRESS_VERSION，无法区分新旧版本数据")
        dry_run = bool(options.get("dry_run"))
        purge_baselines = bool(options.get("purge_legacy_baselines"))

        counts = {}
        legacy_snapshot_ids_sql = "SELECT id FROM %s WHERE egress_version IS NULL OR egress_version <> %%s" % SNAPSHOT_TABLE

        counts["observation_record"] = self._scalar(
            "SELECT COUNT(*) FROM %s WHERE snapshot_id IN (%s)" % (OBSERVATION_TABLE, legacy_snapshot_ids_sql),
            [current_version],
        )
        counts["method_evidence"] = self._scalar(
            "SELECT COUNT(*) FROM %s WHERE snapshot_id IN (%s)" % (METHOD_TABLE, legacy_snapshot_ids_sql),
            [current_version],
        )
        counts["verdict_latest"] = self._scalar(
            "SELECT COUNT(*) FROM %s WHERE snapshot_id IS NULL OR snapshot_id IN (%s)" % (VERDICT_TABLE, legacy_snapshot_ids_sql),
            [current_version],
        )
        counts["batch_scan_result"] = self._scalar(
            "SELECT COUNT(*) FROM %s WHERE snapshot_id IS NULL OR snapshot_id IN (%s)" % (SCAN_RESULT_TABLE, legacy_snapshot_ids_sql),
            [current_version],
        )
        counts["snapshot"] = self._scalar(
            "SELECT COUNT(*) FROM %s WHERE egress_version IS NULL OR egress_version <> %%s" % SNAPSHOT_TABLE,
            [current_version],
        )
        counts["candidate_record"] = self._scalar(
            "SELECT COUNT(*) FROM %s WHERE batch_id IN (SELECT id FROM %s WHERE egress_version IS NULL OR egress_version <> %%s)"
            % (CANDIDATE_RECORD_TABLE, CANDIDATE_BATCH_TABLE),
            [current_version],
        )
        counts["candidate_batch"] = self._scalar(
            "SELECT COUNT(*) FROM %s WHERE egress_version IS NULL OR egress_version <> %%s" % CANDIDATE_BATCH_TABLE,
            [current_version],
        )
        if purge_baselines:
            counts["record_baseline"] = self._scalar(
                "SELECT COUNT(*) FROM %s WHERE egress_version IS NULL OR egress_version <> %%s" % BASELINE_TABLE,
                [current_version],
            )
            counts["delegation_baseline"] = self._scalar(
                "SELECT COUNT(*) FROM %s WHERE egress_version IS NULL OR egress_version <> %%s" % DELEGATION_BASELINE_TABLE,
                [current_version],
            )

        for key, value in counts.items():
            self.stdout.write("%s: %s" % (key, value))
        if dry_run:
            self.stdout.write(self.style.WARNING("dry-run：未执行删除"))
            return

        deleted = {}
        deleted["observation_record"] = self._execute(
            "DELETE FROM %s WHERE snapshot_id IN (%s)" % (OBSERVATION_TABLE, legacy_snapshot_ids_sql),
            [current_version],
        )
        deleted["method_evidence"] = self._execute(
            "DELETE FROM %s WHERE snapshot_id IN (%s)" % (METHOD_TABLE, legacy_snapshot_ids_sql),
            [current_version],
        )
        deleted["verdict_latest"] = self._execute(
            "DELETE FROM %s WHERE snapshot_id IS NULL OR snapshot_id IN (%s)" % (VERDICT_TABLE, legacy_snapshot_ids_sql),
            [current_version],
        )
        deleted["batch_scan_result"] = self._execute(
            "DELETE FROM %s WHERE snapshot_id IS NULL OR snapshot_id IN (%s)" % (SCAN_RESULT_TABLE, legacy_snapshot_ids_sql),
            [current_version],
        )
        deleted["snapshot"] = self._execute(
            "DELETE FROM %s WHERE egress_version IS NULL OR egress_version <> %%s" % SNAPSHOT_TABLE,
            [current_version],
        )
        deleted["candidate_record"] = self._execute(
            "DELETE FROM %s WHERE batch_id IN (SELECT id FROM %s WHERE egress_version IS NULL OR egress_version <> %%s)"
            % (CANDIDATE_RECORD_TABLE, CANDIDATE_BATCH_TABLE),
            [current_version],
        )
        deleted["candidate_batch"] = self._execute(
            "DELETE FROM %s WHERE egress_version IS NULL OR egress_version <> %%s" % CANDIDATE_BATCH_TABLE,
            [current_version],
        )
        if purge_baselines:
            deleted["record_baseline"] = self._execute(
                "DELETE FROM %s WHERE egress_version IS NULL OR egress_version <> %%s" % BASELINE_TABLE,
                [current_version],
            )
            deleted["delegation_baseline"] = self._execute(
                "DELETE FROM %s WHERE egress_version IS NULL OR egress_version <> %%s" % DELEGATION_BASELINE_TABLE,
                [current_version],
            )
        for key, value in deleted.items():
            self.stdout.write("deleted %s: %s" % (key, value))
        self.stdout.write(self.style.SUCCESS("清理完成，当前出口版本: %s" % current_version))
