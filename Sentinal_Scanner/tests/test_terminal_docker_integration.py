import tempfile
import time
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

try:
    import docker

    DOCKER_CLIENT = docker.from_env(timeout=3)
    DOCKER_CLIENT.ping()
    DOCKER_CLIENT.images.get("secprobe-terminal:latest")
except Exception:
    DOCKER_CLIENT = None

BACKEND_ROOT = Path(__file__).resolve().parents[1] / "backend"
import sys

if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from scanner.security.terminal_service import TerminalService


@unittest.skipUnless(DOCKER_CLIENT, "Docker and secprobe-terminal:latest are required")
class TerminalDockerIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = DOCKER_CLIENT
        cls.network = cls.client.networks.create(
            f"secprobe-terminal-test-{uuid.uuid4().hex[:10]}",
            driver="bridge",
            internal=True,
            labels={"secprobe.test": "terminal"},
        )
        cls.temp_dir = tempfile.TemporaryDirectory()
        cls.targets = []
        cls.denied_target = cls._start_http_target("DENIED_TARGET_CONTENT")
        denied_ip = cls._container_ip(cls.denied_target)
        cls.approved_target = cls._start_http_target(
            "APPROVED_TARGET_CONTENT",
            redirect_ip=denied_ip,
        )
        cls.approved_ip = cls._container_ip(cls.approved_target)
        cls.denied_ip = denied_ip

    @classmethod
    def tearDownClass(cls):
        for container in getattr(cls, "targets", []):
            try:
                container.remove(force=True)
            except docker.errors.NotFound:
                pass
        if getattr(cls, "network", None):
            cls.network.remove()
        if getattr(cls, "temp_dir", None):
            cls.temp_dir.cleanup()

    @classmethod
    def _start_http_target(cls, body, redirect_ip=None):
        handler = f"""
from http.server import BaseHTTPRequestHandler, HTTPServer
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "http://{redirect_ip}:8000/secret")
            self.end_headers()
            return
        content = {body!r}.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)
    def log_message(self, *_args):
        pass
HTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
"""
        container = cls.client.containers.run(
            "secprobe-terminal:latest",
            command=["python3", "-u", "-c", handler],
            detach=True,
            auto_remove=False,
            network=cls.network.name,
            read_only=True,
            user="10001:10001",
            cap_drop=["ALL"],
            security_opt=["no-new-privileges:true"],
            tmpfs={"/tmp": "rw,noexec,nosuid,nodev,size=4m,uid=10001,gid=10001,mode=700"},
            labels={"secprobe.test": "terminal-fixture"},
        )
        cls.targets.append(container)
        for _ in range(40):
            container.reload()
            if container.status == "running":
                probe = container.exec_run(
                    [
                        "python3",
                        "-c",
                        "import socket; s=socket.create_connection(('127.0.0.1',8000),1); s.close()",
                    ],
                    user="10001:10001",
                )
                if probe.exit_code == 0:
                    return container
            time.sleep(0.1)
        raise RuntimeError("Local terminal network fixture did not become ready.")

    @staticmethod
    def _container_ip(container):
        container.reload()
        networks = container.attrs["NetworkSettings"]["Networks"]
        return next(iter(networks.values()))["IPAddress"]

    @staticmethod
    def _terminate_service_sessions(service):
        for session_id in list(service._sessions):
            service.terminate(session_id, reason="integration_test")

    def _new_service(self, allowed_ip=""):
        service = TerminalService(
            audit_path=Path(self.temp_dir.name) / f"{uuid.uuid4().hex}.sqlite3",
            docker_client=self.client,
            egress_network=self.network.name,
        )
        target_env = patch.dict("os.environ", {
            "SECPROBE_TERMINAL_ALLOWED_TARGETS": "",
            "SECPROBE_TERMINAL_ALLOWED_PRIVATE_TARGETS": allowed_ip,
        })
        target_env.start()
        self.addCleanup(target_env.stop)
        self.addCleanup(self._terminate_service_sessions, service)
        return service

    @staticmethod
    def _exec(session, command):
        return session.container.exec_run(
            command,
            user="10001:10001",
            workdir=session.workspace,
        )

    def test_os_tools_permissions_network_policy_and_bypass_resistance(self):
        service = self._new_service()
        offline = service.create_session(
            tenant_id="test",
            actor_id=f"offline-{uuid.uuid4()}",
            user_label="integration-test",
        )
        self.addCleanup(service.terminate, offline.session_id)

        os_release = self._exec(offline, ["cat", "/etc/os-release"])
        self.assertEqual(os_release.exit_code, 0)
        self.assertIn(b"ID=kali", os_release.output)

        identity = self._exec(offline, ["id", "-u"])
        self.assertEqual(identity.output.strip(), b"10001")
        tools = self._exec(
            offline,
            [
                "/bin/bash",
                "-lc",
                "command -v nmap ping git python3 pip curl wget dig nslookup "
                "nikto sqlmap gobuster traceroute ffuf hydra john",
            ],
        )
        self.assertEqual(tools.exit_code, 0, tools.output.decode(errors="replace"))
        ffuf_version = self._exec(offline, ["ffuf", "-V"])
        self.assertEqual(ffuf_version.exit_code, 0, ffuf_version.output.decode(errors="replace"))
        self.assertIn(b"ffuf version:", ffuf_version.output)
        hydra_help = self._exec(offline, ["hydra", "-h"])
        self.assertIn(b"Hydra v", hydra_help.output)
        john_build = self._exec(offline, ["john", "--list=build-info"])
        self.assertEqual(john_build.exit_code, 0, john_build.output.decode(errors="replace"))
        self.assertIn(b"Version:", john_build.output)

        apt = self._exec(offline, ["apt-get", "install", "-y", "nmap"])
        self.assertNotEqual(apt.exit_code, 0)
        self.assertIn(b"Permission denied", apt.output)
        self.assertNotEqual(self._exec(offline, ["bash", "-lc", "command -v sudo"]).exit_code, 0)

        self.assertNotEqual(self._exec(offline, ["touch", "/etc/secprobe-read-only-test"]).exit_code, 0)
        for path in (
            f"{offline.workspace}/workspace-check",
            "/tmp/secprobe-temp-check",
            "/home/terminal/secprobe-home-check",
        ):
            self.assertEqual(self._exec(offline, ["touch", path]).exit_code, 0, path)
        self.assertEqual(
            offline.container.attrs["HostConfig"]["ReadonlyRootfs"],
            True,
        )

        no_target_route = self._exec(offline, ["ip", "-4", "route"])
        self.assertEqual(no_target_route.exit_code, 0)
        self.assertEqual(no_target_route.output.strip(), b"")
        no_route_nmap = self._exec(
            offline,
            ["nmap", "-sT", "-Pn", "-n", "-p", "8000", self.approved_ip],
        )
        self.assertNotIn(b"8000/tcp open", no_route_nmap.output)
        self.assertTrue(
            b"failed to determine route" in no_route_nmap.output.lower()
            or b"8000/tcp filtered" in no_route_nmap.output,
            no_route_nmap.output.decode(errors="replace"),
        )
        offline_network = self._exec(
            offline,
            ["curl", "--noproxy", "*", "--connect-timeout", "1", f"http://{self.approved_ip}:8000/"],
        )
        self.assertNotEqual(offline_network.exit_code, 0)

        approved_service = self._new_service(self.approved_ip)
        approved = approved_service.create_session(
            tenant_id="test",
            actor_id=f"approved-{uuid.uuid4()}",
            user_label="integration-test",
        )
        self.addCleanup(approved_service.terminate, approved.session_id)
        self.assertEqual(approved.allowed_target_count, 1)

        routes = self._exec(approved, ["ip", "-4", "route"])
        self.assertIn(b"172.", routes.output)
        response = self._exec(
            approved,
            ["curl", "--noproxy", "*", "--connect-timeout", "2", f"http://{self.approved_ip}:8000/"],
        )
        self.assertEqual(response.exit_code, 0, response.output.decode(errors="replace"))
        self.assertIn(b"APPROVED_TARGET_CONTENT", response.output)

        nmap = self._exec(
            approved,
            ["nmap", "-sT", "-Pn", "-n", "-p", "8000", self.approved_ip],
        )
        self.assertEqual(nmap.exit_code, 0, nmap.output.decode(errors="replace"))
        self.assertIn(b"8000/tcp open", nmap.output)

        ping = self._exec(approved, ["ping", "-c", "1", "-W", "2", self.approved_ip])
        self.assertEqual(ping.exit_code, 0, ping.output.decode(errors="replace"))

        direct_bypass = self._exec(
            approved,
            ["curl", "--noproxy", "*", "--connect-timeout", "1", f"http://{self.denied_ip}:8000/"],
        )
        self.assertNotEqual(direct_bypass.exit_code, 0)
        redirected = self._exec(
            approved,
            [
                "curl",
                "--noproxy",
                "*",
                "--location",
                "--max-time",
                "2",
                f"http://{self.approved_ip}:8000/redirect",
            ],
        )
        self.assertNotEqual(redirected.exit_code, 0)
        self.assertNotIn(b"DENIED_TARGET_CONTENT", redirected.output)

        resolve_bypass = self._exec(
            approved,
            [
                "curl",
                "--noproxy",
                "*",
                "--connect-timeout",
                "1",
                "--resolve",
                f"denied.test:8000:{self.denied_ip}",
                "http://denied.test:8000/",
            ],
        )
        self.assertNotEqual(resolve_bypass.exit_code, 0)

        ipv6_bypass = self._exec(
            approved,
            [
                "curl",
                "--noproxy",
                "*",
                "--connect-timeout",
                "1",
                "-g",
                "http://[fd00::1]:8000/",
            ],
        )
        self.assertNotEqual(ipv6_bypass.exit_code, 0)
        metadata_bypass = self._exec(
            approved,
            [
                "curl",
                "--noproxy",
                "*",
                "--connect-timeout",
                "1",
                "http://169.254.169.254/",
            ],
        )
        self.assertNotEqual(metadata_bypass.exit_code, 0)

        dns = self._exec(approved, ["getent", "ahostsv4", "approved.test"])
        self.assertNotEqual(dns.exit_code, 0)
        route_bypass = self._exec(
            approved,
            ["ip", "route", "add", f"{self.denied_ip}/32", "dev", "eth0"],
        )
        self.assertNotEqual(route_bypass.exit_code, 0)
        firewall_bypass = self._exec(approved, ["iptables", "-F", "OUTPUT"])
        self.assertNotEqual(firewall_bypass.exit_code, 0)

        gateway_rules = approved.egress_gateway.exec_run(
            ["iptables", "-S", "OUTPUT"],
            user="0:0",
        )
        self.assertEqual(gateway_rules.exit_code, 0)
        self.assertIn(b"-P OUTPUT DROP", gateway_rules.output)
        self.assertIn(b"169.254.0.0/16 -j DROP", gateway_rules.output)
        self.assertIn(
            f"-A OUTPUT -d {self.approved_ip}/32 -j ACCEPT".encode(),
            gateway_rules.output,
        )
        self.assertNotIn(
            f"-A OUTPUT -d {self.denied_ip}/32 -j ACCEPT".encode(),
            gateway_rules.output,
        )

    def test_default_bridge_route_exists_and_host_gateway_is_blocked(self):
        service = TerminalService(
            audit_path=Path(self.temp_dir.name) / f"{uuid.uuid4().hex}.sqlite3",
            docker_client=self.client,
        )
        target_env = patch.dict("os.environ", {
            "SECPROBE_TERMINAL_ALLOWED_TARGETS": "",
            "SECPROBE_TERMINAL_ALLOWED_PRIVATE_TARGETS": "172.16.42.42",
        })
        target_env.start()
        self.addCleanup(target_env.stop)
        self.addCleanup(self._terminate_service_sessions, service)
        session = service.create_session(
            tenant_id="test",
            actor_id=f"bridge-{uuid.uuid4()}",
            user_label="integration-test",
        )

        route = self._exec(session, ["ip", "-4", "route"])
        self.assertIn(b"default via", route.output)
        default_gateway = route.output.decode().split("default via ", 1)[1].split()[0]
        firewall = session.egress_gateway.exec_run(
            ["iptables", "-S", "OUTPUT"],
            user="0:0",
        )
        self.assertEqual(firewall.exit_code, 0)
        self.assertIn(f"-d {default_gateway}/32 -j DROP".encode(), firewall.output)
        self.assertIn(b"-A OUTPUT -d 172.16.42.42/32 -j ACCEPT", firewall.output)
