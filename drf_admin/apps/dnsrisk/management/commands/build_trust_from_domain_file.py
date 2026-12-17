import json
from pathlib import Path

from django.core.management.base import BaseCommand, CommandError

from dnsrisk.services import (
    build_trust_manifest_from_file,
    bulk_review_host_candidates,
    chunked,
    discover_candidate_records,
    import_trust_manifest,
)
from dnsrisk.models import DnsTrustDomain, DnsTrustHost


class Command(BaseCommand):
    help = "从本地域名列表构建 DNS 可信库：导入主清单、探测候选记录并自动批准为基线。"

    def add_arguments(self, parser):
        parser.add_argument("--input", type=str, default="china_top_30000_domains.txt")
        parser.add_argument("--limit", type=int, default=0)
        parser.add_argument("--chunk-size", type=int, default=300)
        parser.add_argument("--max-hosts-per-domain", type=int, default=3)
        parser.add_argument("--resolver", type=str, default="223.5.5.5")
        parser.add_argument("--timeout", type=float, default=2.0)
        parser.add_argument("--import-only", action="store_true")
        parser.add_argument("--no-approve", action="store_true")
        parser.add_argument("--output-manifest", type=str, default="")
        parser.add_argument("--source-label", type=str, default="china_top_30000 baseline build")

    def handle(self, *args, **options):
        input_path = str(options["input"]).strip()
        limit = max(0, int(options.get("limit") or 0)) or None
        chunk_size = max(1, int(options.get("chunk_size") or 300))
        max_hosts_per_domain = max(1, int(options.get("max_hosts_per_domain") or 3))
        resolver = str(options.get("resolver") or "223.5.5.5").strip()
        timeout = float(options.get("timeout") or 2.0)
        import_only = bool(options.get("import_only"))
        auto_approve = not bool(options.get("no_approve"))
        source_label = str(options.get("source_label") or "china_top_30000 baseline build").strip()
        snapshot_date = self._today_string()

        try:
            manifest_payload = build_trust_manifest_from_file(
                file_path=input_path,
                limit=limit,
                max_hosts_per_domain=max_hosts_per_domain,
                snapshot_date=snapshot_date,
                environment="prod",
            )
        except ValueError as exc:
            raise CommandError(str(exc))
        manifest = {"domains": manifest_payload["domains"]}
        if not manifest["domains"]:
            raise CommandError("没有从文件中解析出可导入的主域")

        output_manifest = str(options.get("output_manifest") or "").strip()
        if output_manifest:
            path = Path(output_manifest)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
            self.stdout.write(self.style.SUCCESS("已写出主清单: %s" % path))

        self.stdout.write(
            "准备构建可信库: hosts=%s unique_domains=%s resolver=%s timeout=%ss chunk=%s"
            % (
                manifest_payload["stats"]["inputHostCount"],
                manifest_payload["stats"]["domainCount"],
                resolver,
                timeout,
                chunk_size,
            )
        )

        imported_domain_total = 0
        imported_host_total = 0
        discovered_host_total = 0
        candidate_total = 0
        approved_host_total = 0
        baseline_total = 0

        for index, domain_chunk in enumerate(chunked(manifest["domains"], chunk_size), start=1):
            chunk_manifest_text = json.dumps({"domains": domain_chunk}, ensure_ascii=False)
            import_payload = import_trust_manifest(
                manifest_text=chunk_manifest_text,
                format_code="json",
                source_label="%s import chunk=%s" % (source_label, index),
                requested_by=None,
            )
            imported_domain_total += import_payload["domainCount"]
            imported_host_total += import_payload["hostCount"]

            domain_ids = list(
                DnsTrustDomain.objects.filter(
                    environment="prod",
                    domain__in=[item["domain"] for item in domain_chunk],
                ).values_list("id", flat=True)
            )
            self.stdout.write(
                "Chunk %s imported: domains=%s hosts=%s"
                % (index, import_payload["domainCount"], import_payload["hostCount"])
            )

            if import_only:
                continue

            draft_host_ids = list(
                DnsTrustHost.objects.filter(
                    domain_id__in=domain_ids,
                    enabled=True,
                    baseline_status=DnsTrustHost.STATUS_DRAFT,
                ).values_list("id", flat=True)
            )
            if not draft_host_ids:
                self.stdout.write("Chunk %s skipped discovery: no draft hosts" % index)
                continue

            discovery_payload = discover_candidate_records(
                environment="prod",
                host_ids=draft_host_ids,
                resolver=resolver,
                timeout=timeout,
                source_label="%s discovery chunk=%s" % (source_label, index),
                requested_by=None,
            )
            discovered_host_total += discovery_payload["processedHostCount"]
            candidate_total += discovery_payload["candidateCount"]
            self.stdout.write(
                "Chunk %s discovered: hosts=%s candidates=%s ns_hosts=%s"
                % (
                    index,
                    discovery_payload["processedHostCount"],
                    discovery_payload["candidateCount"],
                    discovery_payload["discoveredNsHostCount"],
                )
            )

            if auto_approve and discovery_payload["candidateCount"] > 0:
                approve_payload = bulk_review_host_candidates(
                    batch_id=discovery_payload["batchId"],
                    reviewer=None,
                    approve=True,
                    domain_ids=domain_ids,
                    review_note="auto approved from %s" % source_label,
                )
                approved_host_total += approve_payload["hostCount"]
                baseline_count = DnsTrustHost.objects.filter(domain_id__in=domain_ids, baseline_status=DnsTrustHost.STATUS_TRUSTED).count()
                baseline_total += baseline_count
                self.stdout.write(
                    self.style.SUCCESS(
                        "Chunk %s approved: hosts=%s trusted_hosts_now=%s"
                        % (index, approve_payload["hostCount"], baseline_count)
                    )
                )

        trusted_hosts = DnsTrustHost.objects.filter(domain__environment="prod", baseline_status=DnsTrustHost.STATUS_TRUSTED).count()
        draft_hosts = DnsTrustHost.objects.filter(domain__environment="prod", baseline_status=DnsTrustHost.STATUS_DRAFT).count()
        self.stdout.write(
            self.style.SUCCESS(
                "完成: imported_domains=%s imported_hosts=%s discovered_hosts=%s candidates=%s approved_hosts=%s trusted_hosts=%s draft_hosts=%s"
                % (
                    imported_domain_total,
                    imported_host_total,
                    discovered_host_total,
                    candidate_total,
                    approved_host_total,
                    trusted_hosts,
                    draft_hosts,
                )
            )
        )

    @staticmethod
    def _today_string():
        from django.utils import timezone

        return timezone.now().strftime("%Y-%m-%d")
