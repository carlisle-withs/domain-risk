from unittest import mock

from django.test import TestCase

from dnsrisk.intel_scan import create_intel_scan_task


class IntelScanTaskTargetsTestCase(TestCase):
    """情报任务的检测对象：主域必测，前缀是额外增加的对象。"""

    def _create(self, data):
        with mock.patch("dnsrisk.tasks.run_intel_scan_task.delay") as delay:
            task, invalid = create_intel_scan_task(None, data)
        delay.assert_called_once_with(task.id)
        return task, invalid

    def test_prefixes_add_targets_besides_apex(self):
        task, invalid = self._create({"domains": ["Example.com", "example.org"], "prefixes": ["www", "mail"]})
        self.assertEqual(invalid, [])
        self.assertEqual(
            sorted(task.domains.values_list("fqdn", flat=True)),
            sorted(["example.com", "www.example.com", "mail.example.com", "example.org", "www.example.org", "mail.example.org"]),
        )

    def test_without_prefixes_only_apex_is_tested(self):
        task, _ = self._create({"domains": ["example.com"]})
        self.assertEqual(list(task.domains.values_list("fqdn", flat=True)), ["example.com"])
