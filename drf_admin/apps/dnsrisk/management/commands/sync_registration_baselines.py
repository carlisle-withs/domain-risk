from django.core.management.base import BaseCommand
from django.utils import timezone

from dnsrisk.egress import get_dnsrisk_egress_version
from dnsrisk.models import DnsTrustDomain, DnsTrustRegistrationBaseline
from netprobe.services.executors import collect_registration_info


class Command(BaseCommand):
    help = "采集并保存域名注册信息基线（用于重要域名注册信息被篡改检测）"

    def add_arguments(self, parser):
        parser.add_argument("--environment", default=DnsTrustDomain.ENV_PROD, choices=[DnsTrustDomain.ENV_PROD, DnsTrustDomain.ENV_LAB])
        parser.add_argument("--domains", default="", help="逗号分隔的主域名；留空则从可信主域提取")
        parser.add_argument("--limit", type=int, default=50, help="最多同步多少个主域，默认 50")
        parser.add_argument("--timeout", type=float, default=5.0)
        parser.add_argument("--overwrite", action="store_true", help="覆盖已有注册信息基线")

    def handle(self, *args, **options):
        environment = options["environment"]
        raw_domains = [item.strip().lower().rstrip(".") for item in str(options.get("domains") or "").split(",") if item.strip()]
        if raw_domains:
            domains = list(dict.fromkeys(raw_domains))
        else:
            domains = list(
                DnsTrustDomain.objects.filter(environment=environment, enabled=True)
                .order_by("id")
                .values_list("domain", flat=True)
                .distinct()[: max(1, int(options.get("limit") or 50))]
            )
        egress_version = get_dnsrisk_egress_version()
        saved = 0
        skipped = 0
        for domain_name in domains:
            info = collect_registration_info(domain_name, timeout=options["timeout"])
            if not info.get("available"):
                skipped += 1
                self.stdout.write(self.style.WARNING("[skip] %s reason=%s" % (domain_name, info.get("reason") or "unavailable")))
                continue
            existing = DnsTrustRegistrationBaseline.objects.filter(environment=environment, domain=domain_name).first()
            if existing and not options["overwrite"]:
                skipped += 1
                continue
            defaults = {
                "registrar": str(info.get("registrar") or "")[:255],
                "registry": str(info.get("registry") or "")[:255],
                "statuses_text": __import__("json").dumps(info.get("statuses") or [], ensure_ascii=False),
                "ns_names_text": __import__("json").dumps(info.get("nsNames") or [], ensure_ascii=False),
                "expires_at": str(info.get("expiresAt") or "")[:64],
                "egress_version": egress_version,
                "captured_at": timezone.now(),
                "enabled": True,
                "notes": "由 RDAP 注册信息采集命令导入",
            }
            DnsTrustRegistrationBaseline.objects.update_or_create(
                environment=environment,
                domain=domain_name,
                defaults=defaults,
            )
            saved += 1
            self.stdout.write(self.style.SUCCESS("[ok] %s registrar=%s statuses=%s" % (
                domain_name, defaults["registrar"], ",".join(info.get("statuses") or [])[:120]
            )))
        self.stdout.write("registration baselines: saved=%s skipped=%s total=%s" % (saved, skipped, len(domains)))
