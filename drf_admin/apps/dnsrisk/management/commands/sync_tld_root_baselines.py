from django.core.management.base import BaseCommand

from dnsrisk.models import DnsTrustDomain
from dnsrisk.services import sync_tld_root_baselines


class Command(BaseCommand):
    help = "采集并保存根区 TLD 委派基线（用于顶级域被删除/篡改风险检测）"

    def add_arguments(self, parser):
        parser.add_argument("--environment", default=DnsTrustDomain.ENV_PROD, choices=[DnsTrustDomain.ENV_PROD, DnsTrustDomain.ENV_LAB])
        parser.add_argument("--tlds", default="", help="逗号分隔的 TLD 列表；留空则从已启用的可信主域自动提取")
        parser.add_argument("--root-servers", default="", help="逗号分隔的根服务器 IP；留空使用默认根服务器列表")
        parser.add_argument("--timeout", type=float, default=3.0)

    def handle(self, *args, **options):
        tlds = [item.strip() for item in str(options.get("tlds") or "").split(",") if item.strip()]
        root_servers = [item.strip() for item in str(options.get("root_servers") or "").split(",") if item.strip()]
        result = sync_tld_root_baselines(
            environment=options["environment"],
            tlds=tlds,
            root_servers=root_servers or None,
            timeout=options["timeout"],
        )
        for item in result.get("results") or []:
            if item.get("ok"):
                self.stdout.write(self.style.SUCCESS("[ok] %(tld)s ns=%(nsNames)s glue=%(glueIps)s" % item))
            else:
                self.stdout.write(self.style.WARNING("[skip] %(tld)s reason=%(reason)s" % item))
        self.stdout.write("synced %s TLD baselines for %s" % (len(result.get("results") or []), result.get("environment")))
