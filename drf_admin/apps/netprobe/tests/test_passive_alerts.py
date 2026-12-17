from datetime import datetime
from unittest import mock

from django.core.cache import cache
from rest_framework.test import APITestCase

from oauth.models import Users


class PassiveAlertsApiTests(APITestCase):
    def setUp(self):
        cache.clear()
        self.user = Users.objects.create_user(username="passive", password="pass123456", mobile="13800000010")

    def test_passive_alerts_requires_login(self):
        response = self.client.get("/api/netprobe/passive-alerts/overview")
        self.assertIn(response.status_code, (401, 403))

    def test_passive_alerts_public_preset_returns_stable_clues(self):
        self.client.force_authenticate(self.user)

        response = self.client.get("/api/netprobe/passive-alerts/overview", {"preset": "public", "size": 8})

        self.assertEqual(response.status_code, 200)
        payload = response.data["data"]
        self.assertEqual(payload["summary"]["totalAlerts"], 4)
        alert_types = [row["alertType"] for row in payload["rows"]]
        self.assertIn("gtld error", alert_types)
        self.assertIn("ip hijack", alert_types)
        self.assertEqual(payload["rows"][0]["queryDomain"], "critical-pay.demo.example")

    @mock.patch("netprobe.selectors.passive_alerts.connections")
    def test_passive_alerts_overview_degrades_when_db_not_configured(self, mocked_connections):
        from django.db.utils import ConnectionDoesNotExist

        self.client.force_authenticate(self.user)
        mocked_connections.__getitem__.side_effect = ConnectionDoesNotExist("passive_alerts")

        response = self.client.get("/api/netprobe/passive-alerts/overview")

        self.assertEqual(response.status_code, 200)
        payload = response.data["data"]
        self.assertFalse(payload["available"])
        self.assertEqual(payload["summary"]["totalAlerts"], 0)
        self.assertEqual(payload["rows"], [])

    @mock.patch("netprobe.selectors.passive_alerts.connections")
    def test_passive_alerts_overview_parses_rows(self, mocked_connections):
        self.client.force_authenticate(self.user)
        cursor = mocked_connections.__getitem__.return_value.cursor.return_value.__enter__.return_value

        def execute_side_effect(sql, params=None):
            cursor.description = []
            cursor._rows = []
            if "COUNT(*) AS value" in sql:
                cursor.description = [("value",)]
                cursor._rows = [(2,)]
            elif "MAX(create_time) AS value" in sql:
                cursor.description = [("value",)]
                cursor._rows = [(datetime(2026, 5, 12, 14, 26, 52),)]
            elif "COUNT(DISTINCT JSON_UNQUOTE(JSON_EXTRACT(raw_content, '$.data.querydomain'))) AS value" in sql:
                cursor.description = [("value",)]
                cursor._rows = [(1,)]
            elif "COUNT(DISTINCT JSON_UNQUOTE(JSON_EXTRACT(raw_content, '$.data.serverip'))) AS value" in sql:
                cursor.description = [("value",)]
                cursor._rows = [(2,)]
            elif "SELECT alert_type AS alertType, COUNT(*) AS count" in sql:
                cursor.description = [("alertType",), ("count",)]
                cursor._rows = [("gtld error", 2)]
            elif "DATE_FORMAT(create_time" in sql:
                cursor.description = [("name",), ("value",)]
                cursor._rows = [("2026-05-12 14:00", 2)]
            elif "$.data.rcode" in sql:
                cursor.description = [("name",), ("value",)]
                cursor._rows = [("4", 2)]
            elif "$.data.querytype" in sql:
                cursor.description = [("name",), ("value",)]
                cursor._rows = [("65", 2)]
            elif "$.data.querydomain')) AS name" in sql:
                cursor.description = [("name",), ("value",)]
                cursor._rows = [("www.example.com", 2)]
            elif "$.data.serverip')) AS name" in sql:
                cursor.description = [("name",), ("value",)]
                cursor._rows = [("1.1.1.1", 2)]
            elif "SELECT id, alert_type, raw_content, create_time" in sql:
                cursor.description = [("id",), ("alert_type",), ("raw_content",), ("create_time",)]
                cursor._rows = [
                    (
                        1,
                        "gtld error",
                        '{"type":"gtld error","time":"20260512142652","data":{"serverip":"1.1.1.1","querydomain":"www.example.com","querytype":65,"rcode":4,"comments":"sample"}}',
                        datetime(2026, 5, 12, 14, 26, 52),
                    )
                ]

        cursor.execute.side_effect = execute_side_effect
        cursor.fetchall.side_effect = lambda: cursor._rows
        cursor.fetchone.side_effect = lambda: cursor._rows[0] if cursor._rows else None

        response = self.client.get(
            "/api/netprobe/passive-alerts/overview",
            {"window": "24h", "alert_type": "gtld error", "keyword": "example", "page": 1, "size": 20},
        )

        self.assertEqual(response.status_code, 200)
        payload = response.data["data"]
        self.assertEqual(payload["summary"]["totalAlerts"], 2)
        self.assertEqual(payload["rows"][0]["queryDomain"], "www.example.com")
        self.assertEqual(payload["rows"][0]["serverIp"], "1.1.1.1")
        self.assertEqual(payload["pagination"]["totalPages"], 1)
