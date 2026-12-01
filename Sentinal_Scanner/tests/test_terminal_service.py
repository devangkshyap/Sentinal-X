import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from scanner.security.terminal_service import (
    COMMAND_CPU_TIMEOUT_SECONDS,
    MAX_OUTPUT_BYTES,
    TerminalService,
    redact_command,
)
import api_server


class FakeContainer:
    def __init__(self):
        self.id = "container-id"
        self.client = SimpleNamespace(api=Mock())
        self.client.api.exec_create.return_value = {"Id": "exec-id"}
        self.client.api.exec_start.return_value = Mock()
        self.client.api.exec_resize = Mock()
        self.kill = Mock()
        self.stop = Mock()
        self.exec_run = Mock(return_value=SimpleNamespace(exit_code=0))


class FakeDocker:
    def __init__(self):
        self.container = FakeContainer()
        self.images = SimpleNamespace(get=Mock())
        self.containers = SimpleNamespace(run=Mock(return_value=self.container))


class TerminalServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        target_env = patch.dict("os.environ", {
            "SECPROBE_TERMINAL_ALLOWED_TARGETS": "",
            "SECPROBE_TERMINAL_ALLOWED_PRIVATE_TARGETS": "",
        })
        target_env.start()
        self.addCleanup(target_env.stop)
        self.docker = FakeDocker()
        self.service = TerminalService(
            audit_path=Path(self.temp_dir.name) / "terminal-audit.sqlite3",
            docker_client=self.docker,
        )
        self.session = self.service.create_session(
            tenant_id="tenant-a",
            actor_id="principal-a",
            user_label="Security admin",
        )
        self.addCleanup(self.service.terminate, self.session.session_id)

    def test_container_is_isolated_and_resource_limited(self):
        args = self.docker.containers.run.call_args.kwargs
        self.assertEqual(args["network_mode"], "none")
        self.assertEqual(args["read_only"], True)
        self.assertEqual(args["mem_limit"], "256m")
        self.assertEqual(args["nano_cpus"], 500_000_000)
        self.assertEqual(args["pids_limit"], 64)
        self.assertEqual(args["cap_drop"], ["ALL"])
        self.assertEqual(args["user"], "10001:10001")
        self.assertEqual(args["auto_remove"], True)
        self.assertFalse(args.get("volumes"))
        self.assertNotIn("/var/run/docker.sock", str(args))
        self.assertEqual(
            self.docker.container.exec_run.call_args.args[0][-1],
            f"/workspace/{self.session.session_id}",
        )
        self.assertEqual(args["tmpfs"]["/tmp"].split(",")[0], "rw")
        self.assertEqual(args["tmpfs"]["/home/terminal"].split(",")[0], "rw")
        self.assertEqual(args["command"][0], "timeout")

    def test_approved_targets_use_per_session_firewall_gateway(self):
        gateway = FakeContainer()
        terminal = FakeContainer()
        docker = FakeDocker()
        docker.containers.run.side_effect = [gateway, terminal]
        service = TerminalService(
            audit_path=Path(self.temp_dir.name) / "allowlisted.sqlite3",
            docker_client=docker,
        )
        with patch.dict(
            "os.environ",
            {
                "SECPROBE_TERMINAL_ALLOWED_TARGETS": "8.8.8.8,1.1.1.1,8.8.8.8",
                "SECPROBE_TERMINAL_ALLOWED_PRIVATE_TARGETS": "192.168.20.4,10.20.0.8",
            },
        ):
            session = service.create_session(
                tenant_id="tenant-a",
                actor_id="principal-b",
                user_label="Security admin",
            )
        self.addCleanup(service.terminate, session.session_id)
        gateway_args, terminal_args = (
            call.kwargs for call in docker.containers.run.call_args_list
        )
        self.assertEqual(gateway_args["cap_drop"], ["ALL"])
        self.assertEqual(gateway_args["cap_add"], ["NET_ADMIN"])
        self.assertTrue(gateway_args["read_only"])
        self.assertEqual(gateway_args["sysctls"]["net.ipv6.conf.all.disable_ipv6"], "1")
        self.assertEqual(terminal_args["network_mode"], "container:container-id")
        self.assertEqual(terminal_args["cap_drop"], ["ALL"])
        self.assertNotIn("NET_ADMIN", terminal_args.get("cap_add", []))
        self.assertNotIn("NET_RAW", terminal_args.get("cap_add", []))
        self.assertEqual(session.allowed_target_count, 4)
        firewall = gateway.exec_run.call_args.args[0][-1]
        self.assertIn("iptables -P OUTPUT DROP", firewall)
        self.assertIn("iptables -A OUTPUT -d 8.8.8.8 -j ACCEPT", firewall)
        self.assertIn("iptables -A OUTPUT -d 1.1.1.1 -j ACCEPT", firewall)
        self.assertIn("iptables -A OUTPUT -d 192.168.20.4 -j ACCEPT", firewall)
        self.assertIn("iptables -A OUTPUT -d 10.20.0.8 -j ACCEPT", firewall)
        self.assertIn("169.254.0.0/16 -j DROP", firewall)
        self.assertIn("iptables -P OUTPUT DROP", firewall)
        self.assertNotIn("0.0.0.0/0", firewall)
        self.assertEqual(gateway_args["dns"], ["127.0.0.1"])
        self.assertEqual(gateway_args["sysctls"]["net.ipv4.ping_group_range"], "10001 10001")

    def test_terminal_allowlist_rejects_hostnames_networks_and_ipv6(self):
        for target in (
            "scanner.example",
            "192.0.2.0/24",
            "2001:db8::1",
            "169.254.169.254",
            "127.0.0.1",
            "192.0.2.10",
            "010.000.000.001",
        ):
            with self.subTest(target=target), patch.dict(
                "os.environ",
                {"SECPROBE_TERMINAL_ALLOWED_TARGETS": target},
            ):
                with self.assertRaisesRegex(RuntimeError, "SECPROBE_TERMINAL_ALLOWED_TARGETS"):
                    self.service._allowed_targets()

    def test_private_allowlist_requires_exact_rfc1918_hosts(self):
        for target in ("scanner.example", "172.16.0.0/12", "169.254.20.2", "192.0.2.10"):
            with self.subTest(target=target), patch.dict(
                "os.environ",
                {
                    "SECPROBE_TERMINAL_ALLOWED_TARGETS": "",
                    "SECPROBE_TERMINAL_ALLOWED_PRIVATE_TARGETS": target,
                },
            ):
                with self.assertRaisesRegex(RuntimeError, "SECPROBE_TERMINAL_ALLOWED_PRIVATE_TARGETS"):
                    self.service._allowed_targets()

    def test_terminating_session_also_removes_egress_gateway(self):
        gateway = FakeContainer()
        terminal = FakeContainer()
        docker = FakeDocker()
        docker.containers.run.side_effect = [gateway, terminal]
        service = TerminalService(
            audit_path=Path(self.temp_dir.name) / "gateway-cleanup.sqlite3",
            docker_client=docker,
        )
        with patch.dict(
            "os.environ",
            {
                "SECPROBE_TERMINAL_ALLOWED_TARGETS": "",
                "SECPROBE_TERMINAL_ALLOWED_PRIVATE_TARGETS": "192.168.20.4",
            },
        ):
            session = service.create_session(
                tenant_id="tenant-a",
                actor_id="principal-c",
                user_label="Security admin",
            )
        service.terminate(session.session_id)
        terminal.kill.assert_called_once()
        gateway.kill.assert_called_once()

    def test_session_is_scoped_to_principal_and_tenant(self):
        self.assertIsNotNone(self.service.get_owned_session(
            self.session.session_id,
            tenant_id="tenant-a",
            actor_id="principal-a",
        ))
        self.assertIsNone(self.service.get_owned_session(
            self.session.session_id,
            tenant_id="tenant-a",
            actor_id="principal-b",
        ))
        self.assertIsNone(self.service.get_owned_session(
            self.session.session_id,
            tenant_id="tenant-b",
            actor_id="principal-a",
        ))

    def test_unavailable_container_runtime_fails_closed(self):
        service = TerminalService(
            audit_path=Path(self.temp_dir.name) / "unavailable.sqlite3",
        )
        with patch("docker.from_env", side_effect=OSError("Docker daemon unavailable")):
            with self.assertRaisesRegex(RuntimeError, "terminal container runtime is unavailable"):
                service.create_session(
                    tenant_id="tenant-a",
                    actor_id="principal-a",
                    user_label="principal-a",
                )
        self.assertFalse(service._sessions)

    def test_disconnect_terminates_owned_container(self):
        self.session.socket_id = "socket-a"
        self.assertEqual(self.service.disconnect_socket("socket-a"), 1)
        self.docker.container.kill.assert_called_once()
        self.assertIsNone(self.service.get_owned_session(
            self.session.session_id,
            tenant_id="tenant-a",
            actor_id="principal-a",
        ))

    def test_idle_session_cleanup(self):
        self.session.last_activity -= 3600
        with patch.dict("os.environ", {"SECPROBE_TERMINAL_IDLE_TIMEOUT_SECONDS": "30"}):
            self.assertEqual(self.service.cleanup_expired(), 1)
        self.docker.container.kill.assert_called_once()

    def test_command_redaction_does_not_persist_credentials(self):
        command = "curl --api-key=api-secret-value --password 'hunter 2'"
        safe = redact_command(command)
        self.assertNotIn("api-secret-value", safe)
        self.assertNotIn("hunter 2", safe)
        self.service._write_audit(self.session, command, 7)
        connection = sqlite3.connect(self.service.audit_path)
        try:
            row = connection.execute(
                "SELECT user,session_id,command,exit_code FROM terminal_audit"
            ).fetchone()
        finally:
            connection.close()
        self.assertEqual(row[0], "Security admin")
        self.assertEqual(row[1], self.session.session_id)
        self.assertNotIn("api-secret-value", row[2])
        self.assertNotIn("hunter 2", row[2])
        self.assertEqual(row[3], 7)

    def test_password_prompt_input_is_not_recorded(self):
        self.session.attachment = SimpleNamespace(sendall=Mock())
        self.session.suppress_next_input = True
        self.service.write_input(self.session, "unlogged-password\r")
        self.assertFalse(self.session.pending_commands)

    def test_input_and_resize_limits(self):
        with self.assertRaises(ValueError):
            self.service.write_input(self.session, "x" * 9000)
        with self.assertRaises(ValueError):
            self.service.resize(self.session, 0, 24)

    def test_interactive_shell_has_hard_command_cpu_limit(self):
        class ClosedSocket:
            def recv(self, _size):
                return b""

            def close(self):
                pass

        self.docker.container.client.api.exec_start.return_value = ClosedSocket()
        self.service.connect(self.session, "socket-a", lambda *_args: None)
        self.session.reader.join(timeout=1)
        command = self.docker.container.client.api.exec_create.call_args.args[1]
        self.assertIn(f"ulimit -t {COMMAND_CPU_TIMEOUT_SECONDS}", command[-1])
        self.assertTrue(self.docker.container.client.api.exec_start.call_args.kwargs["tty"])

    def test_output_limit_is_configured(self):
        self.assertEqual(MAX_OUTPUT_BYTES, 1_000_000)
        self.assertEqual(COMMAND_CPU_TIMEOUT_SECONDS, 60)

    def test_exceeding_output_limit_terminates_the_container(self):
        class OutputStream:
            def __init__(self):
                self.reads = 0

            def recv(self, _size):
                self.reads += 1
                return b"large" if self.reads == 1 else b""

            def close(self):
                pass

        self.session.attachment = OutputStream()
        self.session.socket_id = "socket-a"
        self.session.output_bytes = MAX_OUTPUT_BYTES - 1
        events = []
        self.service._read_output(self.session, lambda _session, event: events.append(event))
        self.assertTrue(any(event.get("type") == "error" for event in events))
        self.docker.container.kill.assert_called_once()

    def test_terminal_http_route_requires_admin_authentication(self):
        with patch.dict("os.environ", {
            "secprobe_ENTERPRISE_AUTH": "true",
            "secprobe_API_KEYS": "terminal-admin,terminal-scanner",
        }):
            with patch.dict("scanner.security.enterprise_auth.API_KEYS", {
                "terminal-admin": {"role": "admin", "tenant_id": "tenant-a", "org": "Admin"},
                "terminal-scanner": {"role": "scanner", "tenant_id": "tenant-a", "org": "Scanner"},
            }):
                client = api_server.app.test_client()
                unauthenticated = client.post("/api/terminal/sessions")
                scanner = client.post(
                    "/api/terminal/sessions",
                    headers={"X-API-KEY": "terminal-scanner"},
                )
        self.assertEqual(unauthenticated.status_code, 401)
        self.assertEqual(scanner.status_code, 403)

    def test_terminal_api_reports_disabled_and_restricted_network_states(self):
        with patch.dict("os.environ", {
            "secprobe_ENTERPRISE_AUTH": "true",
            "secprobe_API_KEYS": "terminal-admin",
            "SECPROBE_TERMINAL_ALLOWED_TARGETS": "",
            "SECPROBE_TERMINAL_ALLOWED_PRIVATE_TARGETS": "",
        }):
            with patch.dict("scanner.security.enterprise_auth.API_KEYS", {
                "terminal-admin": {"role": "admin", "tenant_id": "tenant-a", "org": "Admin"},
            }), patch.object(api_server, "terminal_service", self.service):
                client = api_server.app.test_client()
                offline = client.post(
                    "/api/terminal/sessions",
                    headers={"X-API-KEY": "terminal-admin"},
                )
                with patch.dict(
                    "os.environ",
                    {"SECPROBE_TERMINAL_ALLOWED_PRIVATE_TARGETS": "192.168.20.4"},
                ):
                    restricted = client.post(
                        "/api/terminal/sessions",
                        headers={"X-API-KEY": "terminal-admin"},
                    )

        self.assertEqual(offline.status_code, 201)
        self.assertEqual(offline.json["network_mode"], "disabled")
        self.assertEqual(offline.json["allowed_target_count"], 0)
        self.assertEqual(restricted.status_code, 201)
        self.assertEqual(restricted.json["network_mode"], "restricted")
        self.assertEqual(restricted.json["allowed_target_count"], 1)
        for response in (offline, restricted):
            self.addCleanup(self.service.terminate, response.json["session_id"])

    def test_non_admin_socket_cannot_open_terminal(self):
        with patch.dict("os.environ", {
            "secprobe_ENTERPRISE_AUTH": "true",
            "secprobe_API_KEYS": "terminal-scanner",
        }):
            with patch.dict("scanner.security.enterprise_auth.API_KEYS", {
                "terminal-scanner": {"role": "scanner", "tenant_id": "tenant-a", "org": "Scanner"},
            }):
                client = api_server.socketio.test_client(
                    api_server.app,
                    auth={"api_key": "terminal-scanner"},
                )
                self.addCleanup(client.disconnect)
                client.emit("terminal_connect", {"session_id": "not-owned"})
                events = client.get_received()
        self.assertTrue(any(
            event["name"] == "terminal_error"
            and "not authorized" in event["args"][0]["error"].lower()
            for event in events
        ))


if __name__ == "__main__":
    unittest.main()
