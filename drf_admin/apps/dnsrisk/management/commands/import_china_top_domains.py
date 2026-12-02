import json
import re
from pathlib import Path

import requests
from django.core.management.base import BaseCommand, CommandError

from dnsrisk.services import import_trust_manifest, infer_zone_domain, normalize_name


CHINAZ_LIST_URL = "https://top.chinaz.com/all/%s"
SITE_RE = re.compile(r"site_([^/]+?)\.html")


def build_page_url(page):
    return CHINAZ_LIST_URL % ("index.html" if page == 1 else "index_%s.html" % page)


def fetch_page_hosts(page):
    response = requests.get(
        build_page_url(page),
        timeout=20,
        headers={"User-Agent": "Mozilla/5.0"},
    )
    if response.status_code != 200:
        raise CommandError("获取 Chinaz 榜单失败: page=%s status=%s" % (page, response.status_code))
    page_hosts = []
    seen = set()
    for item in SITE_RE.findall(response.text):
        host = normalize_name(item)
        if not host or host in seen:
            continue
        seen.add(host)
        page_hosts.append(host)
    return page_hosts


def build_manifest(limit, snapshot_date):
    rank = 0
    page = 1
    domain_order = []
    domain_map = {}
    while len(domain_order) < limit:
        page_hosts = fetch_page_hosts(page)
        if not page_hosts:
            break
        for host in page_hosts:
            rank += 1
            root_domain = infer_zone_domain(host, fallback=host)
            if not root_domain:
                continue
            entry = domain_map.get(root_domain)
            if not entry:
                entry = {
                    "domain": root_domain,
                    "owner": "chinaz",
                    "importance": "critical" if len(domain_order) < 100 else ("high" if len(domain_order) < 500 else "medium"),
                    "environment": "prod",
                    "notes": "source=chinaz rank=%s snapshot=%s" % (rank, snapshot_date),
                    "key_hosts": [],
                    "_seen_hosts": set(),
                }
                domain_map[root_domain] = entry
                domain_order.append(root_domain)
            if host not in entry["_seen_hosts"] and len(entry["key_hosts"]) < 3:
                entry["_seen_hosts"].add(host)
                entry["key_hosts"].append(
                    {
                        "fqdn": host,
                        "allow_wildcard": False,
                        "allow_axfr": False,
                        "allow_rebind": False,
                        "dnssec_expected": False,
                        "enabled": True,
                        "notes": "source=chinaz rank=%s snapshot=%s" % (rank, snapshot_date),
                    }
                )
            if len(domain_order) >= limit:
                break
        page += 1
        if page > 400:
            break
    domains = []
    for domain in domain_order[:limit]:
        item = dict(domain_map[domain])
        item.pop("_seen_hosts", None)
        domains.append(item)
    return {"domains": domains}


class Command(BaseCommand):
    help = "从 Chinaz 网站总排名抓取中国热门站点，按 prod/draft 主清单导入 DNS 可信库。"

    def add_arguments(self, parser):
        parser.add_argument("--limit", type=int, default=1000)
        parser.add_argument("--dry-run", action="store_true")
        parser.add_argument("--output", type=str, default="")
        parser.add_argument("--source-label", type=str, default="chinaz top domains")

    def handle(self, *args, **options):
        limit = max(1, min(int(options["limit"]), 5000))
        snapshot_date = self._today_string()
        manifest = build_manifest(limit=limit, snapshot_date=snapshot_date)
        if len(manifest["domains"]) < limit:
            raise CommandError("只抓到 %s 个主域，未达到目标 %s" % (len(manifest["domains"]), limit))
        manifest_text = json.dumps(manifest, ensure_ascii=False, indent=2)
        output_path = str(options.get("output") or "").strip()
        if output_path:
            path = Path(output_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(manifest_text, encoding="utf-8")
            self.stdout.write(self.style.SUCCESS("已写出主清单: %s" % path))
        if options.get("dry_run"):
            self.stdout.write(self.style.SUCCESS("Dry run 完成: %s 个主域" % len(manifest["domains"])))
            return
        payload = import_trust_manifest(
            manifest_text=manifest_text,
            format_code="json",
            source_label=str(options.get("source_label") or "chinaz top domains"),
            requested_by=None,
        )
        self.stdout.write(
            self.style.SUCCESS(
                "已导入热门中国站点主清单: domains=%s hosts=%s batch=%s"
                % (payload["domainCount"], payload["hostCount"], payload["batchId"])
            )
        )

    @staticmethod
    def _today_string():
        from django.utils import timezone

        return timezone.now().strftime("%Y-%m-%d")
