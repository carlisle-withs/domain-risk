import tempfile
from contextlib import ExitStack
from pathlib import Path
from unittest import TestCase, mock

from dnslab import services


class DnsLabServicesTestCase(TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)
        self.deploy_dir = self.root / "deploy" / "dns-threat-lab"
        self.runtime_dir = self.deploy_dir / "runtime"
        self.resolver_dir = self.runtime_dir / "resolver"
        self.zones_dir = self.resolver_dir / "zones"
        self.root_runtime_dir = self.runtime_dir / "root"
        self.root_zones_dir = self.root_runtime_dir / "zones"
        self.tld_dir = self.runtime_dir / "tld"
        self.tld_zones_dir = self.tld_dir / "zones"
        self.log_dir = self.root / "logs" / "dns-threat-lab"
        self.compose_file = self.deploy_dir / "docker-compose.yml"
        self.compose_file.parent.mkdir(parents=True, exist_ok=True)
        self.compose_file.write_text("services: {}\n", encoding="utf-8")

        self.stack = ExitStack()
        for name, value in {
            "ROOT_DIR": self.root,
            "DEPLOY_DIR": self.deploy_dir,
            "RUNTIME_DIR": self.runtime_dir,
            "RESOLVER_DIR": self.resolver_dir,
            "RESOLVER_ZONES_DIR": self.zones_dir,
            "ROOT_DIR_RUNTIME": self.root_runtime_dir,
            "ROOT_ZONES_DIR": self.root_zones_dir,
            "TLD_DIR": self.tld_dir,
            "TLD_ZONES_DIR": self.tld_zones_dir,
            "LOG_DIR": self.log_dir,
            "COMPOSE_FILE": self.compose_file,
            "STATE_FILE": self.log_dir / "dns-lab-state.json",
            "EVENTS_FILE": self.log_dir / "events.jsonl",
            "LAST_ERROR_FILE": self.log_dir / "last_error.log",
            "METADATA_FILE": self.log_dir / "metadata.json",
            "QUERY_HISTORY_FILE": self.log_dir / "query_history.jsonl",
        }.items():
            self.stack.enter_context(mock.patch.object(services, name, value))
        self.addCleanup(self.stack.close)
        services.ensure_directories()

    def test_ensure_clean_runtime_recreates_root_and_tld_zone_dirs(self):
        (self.root_zones_dir / "stale.zone").write_text("stale", encoding="utf-8")
        (self.tld_zones_dir / "stale.zone").write_text("stale", encoding="utf-8")

        services.ensure_clean_runtime()

        self.assertTrue(self.root_zones_dir.exists())
        self.assertTrue(self.tld_zones_dir.exists())
        self.assertFalse((self.root_zones_dir / "stale.zone").exists())
        self.assertFalse((self.tld_zones_dir / "stale.zone").exists())
        (self.root_zones_dir / "write-check.zone").write_text("ok", encoding="utf-8")
        (self.tld_zones_dir / "write-check.zone").write_text("ok", encoding="utf-8")

    def test_ensure_directories_rebuilds_unwritable_root_runtime_dir(self):
        (self.root_zones_dir / "stale.zone").write_text("stale", encoding="utf-8")
        self.root_runtime_dir.chmod(0o555)

        try:
            services.ensure_directories()
        finally:
            for path in self.runtime_dir.glob("root.unwritable-*"):
                path.chmod(0o755)

        backups = list(self.runtime_dir.glob("root.unwritable-*"))
        self.assertEqual(len(backups), 1)
        self.assertTrue(self.root_zones_dir.exists())
        (self.root_zones_dir / "write-check.zone").write_text("ok", encoding="utf-8")

    def test_regenerate_artifacts_creates_expected_files(self):
        state = services.default_state("dev")
        services.save_state(state)
        metadata = services.regenerate_artifacts("dev", state=state)

        self.assertEqual(metadata["scale"], "dev")
        self.assertTrue((self.resolver_dir / "named.conf").exists())
        self.assertTrue((self.zones_dir / "normal-0001.test.zone").exists())
        named_conf = (self.resolver_dir / "named.conf").read_text(encoding="utf-8")
        self.assertIn('  directory "/tmp";', named_conf)
        self.assertIn('  dnssec-validation no;', named_conf)
        self.assertIn('zone "unreach-0001.test"', named_conf)
        self.assertIn("10.250.30.10", named_conf)
        normal_zone = (self.zones_dir / "normal-0001.test.zone").read_text(encoding="utf-8")
        serial_line = next(line.strip() for line in normal_zone.splitlines() if "; Serial" in line)
        serial = int(serial_line.split()[0])
        self.assertLess(serial, 4294967295)
        wildcard_zone = (self.zones_dir / "wildcard-0001.test.zone").read_text(encoding="utf-8")
        self.assertNotIn("* IN A 203.0.113.66", wildcard_zone)

    def test_set_dynamic_scenario_updates_zone_output(self):
        state = services.default_state("dev")
        services.save_state(state)
        services.regenerate_artifacts("dev", state=state)

        with mock.patch.object(services, "is_running", return_value=False):
            services.set_dynamic_scenario("wildcard_poisoning", True)

        wildcard_zone = (self.zones_dir / "wildcard-0001.test.zone").read_text(encoding="utf-8")
        self.assertIn("* IN A 203.0.113.66", wildcard_zone)

    def test_tld_root_scenarios_generate_and_toggle(self):
        state = services.default_state("dev")
        services.save_state(state)
        metadata = services.regenerate_artifacts("dev", state=state)

        root_zone = (self.root_zones_dir / "root.zone").read_text(encoding="utf-8")
        self.assertIn("tlddel. IN NS ns1.tlddel.", root_zone)
        self.assertIn("tldtamper. IN NS ns1.tldtamper.", root_zone)
        tld_conf = (self.tld_dir / "named.conf").read_text(encoding="utf-8")
        self.assertIn('zone "tlddel"', tld_conf)
        self.assertIn('zone "tldtamper"', tld_conf)
        self.assertIn("www.tlddel-0001.tlddel", metadata["samples"]["tld_deleted"])
        self.assertIn("www.tldtamper-0001.tldtamper", metadata["samples"]["tld_tampered"])

        with mock.patch.object(services, "is_running", return_value=False):
            services.set_dynamic_scenario("tld_deleted", True)
            services.set_dynamic_scenario("tld_tampered", True)

        root_zone = (self.root_zones_dir / "root.zone").read_text(encoding="utf-8")
        self.assertNotIn("tlddel. IN NS", root_zone)
        self.assertIn("tldtamper. IN NS ns1.evil-lab.", root_zone)
        self.assertIn("test. IN NS ns1.test.", root_zone)

        with mock.patch.object(services, "is_running", return_value=False):
            services.reset_lab("dev")
        root_zone = (self.root_zones_dir / "root.zone").read_text(encoding="utf-8")
        self.assertIn("tlddel. IN NS ns1.tlddel.", root_zone)
        self.assertIn("tldtamper. IN NS ns1.tldtamper.", root_zone)

    def test_parse_dig_output_extracts_sections(self):
        payload = services.parse_dig_output(
            """;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1234
;; ANSWER SECTION:
www.normal-0001.test. 300 IN A 203.0.113.100

;; AUTHORITY SECTION:
normal-0001.test. 300 IN NS ns1.normal-0001.test.

;; ADDITIONAL SECTION:
ns1.normal-0001.test. 300 IN A 203.0.113.100

;; Query time: 11 msec
"""
        )
        self.assertEqual(payload["rcode"], "NOERROR")
        self.assertEqual(payload["latency_ms"], 11)
        self.assertEqual(len(payload["answer"]), 1)
        self.assertEqual(len(payload["authority"]), 1)
        self.assertEqual(len(payload["additional"]), 1)

    def test_start_and_stop_use_docker_compose(self):
        state = services.default_state("dev")
        services.save_state(state)
        with mock.patch.object(services, "run_process") as run_process:
            run_process.return_value = mock.Mock(returncode=0, stdout="ok", stderr="")
            services.start_lab("dev")
            services.stop_lab()

        commands = [call.args[0] for call in run_process.call_args_list]
        self.assertTrue(any(command[4:7] == ["up", "-d", "--build"] for command in commands))
        self.assertTrue(any(command[4:6] == ["down", "--remove-orphans"] for command in commands))

    def test_reset_clears_dynamic_state(self):
        state = services.default_state("dev")
        state["dynamic_states"]["dns_rebind"] = True
        services.save_state(state)
        with mock.patch.object(services, "is_running", return_value=False):
            updated = services.reset_lab("dev")
        self.assertFalse(updated["dynamic_states"]["dns_rebind"])

    def test_run_process_uses_utf8_output_decoding(self):
        with mock.patch("dnslab.services.subprocess.run") as subprocess_run:
            subprocess_run.return_value = mock.Mock(returncode=0, stdout="", stderr="")
            services.run_process(["docker", "compose", "ps"])

        _, kwargs = subprocess_run.call_args
        self.assertTrue(kwargs["text"])
        self.assertEqual(kwargs["encoding"], "utf-8")
        self.assertEqual(kwargs["errors"], "replace")

    def test_generate_named_conf_appends_demo_zones(self):
        state = services.default_state("dev")
        services.save_state(state)
        with mock.patch.object(
            services,
            "_load_demo_zone_specs",
            return_value=[
                {
                    "domain": "demo-video-0001.test",
                    "fqdn": "www.demo-video-0001.test",
                    "role": "web",
                    "riskType": "empty_answer",
                    "label": "顶级域服务器空应答",
                }
            ],
        ):
            services.regenerate_artifacts("dev", state=state)

        named_conf = (self.resolver_dir / "named.conf").read_text(encoding="utf-8")
        self.assertIn('zone "demo-video-0001.test"', named_conf)
        demo_zone = (self.zones_dir / "demo-video-0001.test.zone").read_text(encoding="utf-8")
        self.assertIn('www IN TXT "empty-answer-marker"', demo_zone)
