from django.core.management.base import BaseCommand

from dnsrisk.models import DnsTrustDomain
from dnsrisk.services import sync_tld_root_baselines


class Command(BaseCommand):
    help = "采集并保存根区 TLD 委派基线（用于顶级域被删除/篡改风险检测）"

    def add_arguments(self, parser):
        parser.add_argument("--environment", default=DnsTrustDomain.ENV_PROD, choices=[DnsTrustDomain.ENV_PROD, DnsTrustDomain.ENV_LAB])
        parser.add_argument("--tlds", default="", help="逗号分隔的 TLD 列表；留空则按 scope 决定")
        parser.add_argument(
            "--scope",
            choices=["protected", "all"],
            default="protected",
            help="protected=从已启用的可信主域提取 TLD；all=从 IANA 根区获取全球全部 TLD",
        )
        parser.add_argument("--tld-list-file", default="", help="本地 IANA TLD 列表或 root.zone 文件路径；用于无外网环境")
        parser.add_argument("--tld-list-url", default="", help="覆盖 IANA TLD 列表 URL")
        parser.add_argument("--root-zone-url", default="", help="覆盖 IANA root.zone URL")
        parser.add_argument("--root-servers", default="", help="逗号分隔的根服务器 IP；留空使用默认根服务器列表")
        parser.add_argument("--timeout", type=float, default=3.0)
        parser.add_argument("--http-timeout", type=float, default=20.0)
        parser.add_argument("--workers", type=int, default=None, help="并发探测 TLD 数量；默认读取 DNSRISK_TLD_SYNC_MAX_WORKERS 或 8")
        parser.add_argument("--max-servers", type=int, default=5, help="每个 TLD 最多探测的根服务器数量")
        parser.add_argument("--limit", type=int, default=None, help="只同步前 N 个 TLD（调试/冒烟用）")
        parser.add_argument("--verbose", action="store_true", help="输出每个成功 TLD 的详细基线")

    def handle(self, *args, **options):
        tlds = [item.strip() for item in str(options.get("tlds") or "").split(",") if item.strip()]
        root_servers = [item.strip() for item in str(options.get("root_servers") or "").split(",") if item.strip()]
        result = sync_tld_root_baselines(
            environment=options["environment"],
            tlds=tlds,
            root_servers=root_servers or None,
            timeout=options["timeout"],
            include_all_tlds=options.get("scope") == "all",
            tld_list_file=options.get("tld_list_file") or "",
            tld_list_url=options.get("tld_list_url") or "",
            root_zone_url=options.get("root_zone_url") or "",
            http_timeout=options["http_timeout"],
            max_workers=options.get("workers"),
            max_servers=options.get("max_servers") or 5,
            limit=options.get("limit"),
        )
        failures = []
        for item in result.get("results") or []:
            if item.get("ok"):
                if options.get("verbose"):
                    self.stdout.write(self.style.SUCCESS("[ok] %(tld)s ns=%(nsNames)s glue=%(glueIps)s" % item))
            else:
                failures.append(item)
                self.stdout.write(self.style.WARNING("[skip] %(tld)s reason=%(reason)s" % item))
        self.stdout.write(
            "synced %s/%s TLD baselines for %s (failed=%s)"
            % (
                result.get("succeeded", 0),
                result.get("total", len(result.get("results") or [])),
                result.get("environment"),
                result.get("failed", len(failures)),
            )
        )
