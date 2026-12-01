"""Isolated Docker-backed web terminal sessions."""
from __future__ import annotations

import hashlib
import ipaddress
import logging
import os
import re
import sqlite3
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from scanner.utils.redaction import redact_text

LOGGER = logging.getLogger("secprobe.terminal")
DEFAULT_IMAGE = "secprobe-terminal:latest"
MAX_OUTPUT_BYTES = 1_000_000
MAX_INPUT_BYTES = 8_192
MAX_ALLOWED_TARGETS = 128
COMMAND_CPU_TIMEOUT_SECONDS = 60
SESSION_TIMEOUT_SECONDS = 30 * 60
IDLE_TIMEOUT_SECONDS = 10 * 60
MAX_SESSIONS_PER_USER = 2
_RFC1918_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
_EXIT_MARKER = re.compile(rb"\x1eSP_EXIT:(-?\d+)\x1f")
_SECRET_PROMPT = re.compile(
    r"(?i)(?:password|passphrase|passcode|secret|token|credential|api\s+key|private\s+key)"
)
_SENSITIVE_ARGUMENT = re.compile(
    r"(?i)(--?(?:api[-_]?key|token|password|passwd|secret|credential|authorization)"
    r"(?:=|\s+))(\"[^\"]*\"|'[^']*'|[^\s;&|]+)"
)
_SENSITIVE_ENV = re.compile(r"(?i)\b((?:API_KEY|TOKEN|PASSWORD|PASSWD|SECRET|"
                            r"CREDENTIAL|AUTHORIZATION)\w*=)([^\s;&|]+)")


def terminal_actor(user: dict[str, Any], api_key: str | None) -> str:
    user_id = str(user.get("user_id") or user.get("sub") or "").strip()
    if user_id:
        return user_id[:128]
    if api_key:
        return "key:" + hashlib.sha256(api_key.encode("utf-8")).hexdigest()
    return "local-admin"


def redact_command(command: str) -> str:
    safe = str(redact_text(command) or "")
    safe = _SENSITIVE_ARGUMENT.sub(lambda match: match.group(1) + "[REDACTED]", safe)
    return _SENSITIVE_ENV.sub(lambda match: match.group(1) + "[REDACTED]", safe)


@dataclass
class TerminalSession:
    session_id: str
    container: Any
    egress_gateway: Any | None
    tenant_id: str
    actor_id: str
    user_label: str
    workspace: str
    allowed_target_count: int = 0
    created_at: float = field(default_factory=time.monotonic)
    last_activity: float = field(default_factory=time.monotonic)
    output_bytes: int = 0
    socket_id: str | None = None
    attachment: Any = None
    exec_id: str | None = None
    reader: threading.Thread | None = None
    command_buffer: bytearray = field(default_factory=bytearray)
    stream_buffer: bytearray = field(default_factory=bytearray)
    pending_commands: deque[str] = field(default_factory=deque)
    lock: threading.RLock = field(default_factory=threading.RLock)
    terminated: bool = False
    suppress_next_input: bool = False
    prompt_ready: bool = False
    prompt_context: str = ""


class TerminalService:
    """Owns per-user containers and interactive exec streams."""

    def __init__(
        self,
        audit_path: str | os.PathLike[str] | None = None,
        docker_client: Any = None,
        on_terminate=None,
        egress_network: str = "bridge",
    ):
        self.audit_path = Path(
            audit_path or os.environ.get(
                "SECPROBE_TERMINAL_AUDIT_DB",
                str(Path(__file__).resolve().parents[2] / "reports" / "terminal_audit.sqlite3"),
            )
        )
        self._docker_client = docker_client
        self._on_terminate = on_terminate
        self._egress_network = egress_network
        self._sessions: dict[str, TerminalSession] = {}
        self._pending_by_actor: dict[str, int] = {}
        self._lock = threading.RLock()
        self._cleanup_thread = threading.Thread(
            target=self._cleanup_loop,
            daemon=True,
            name="secprobe-terminal-cleanup",
        )
        self._cleanup_thread.start()

    def _cleanup_loop(self) -> None:
        while True:
            time.sleep(15)
            try:
                self.cleanup_expired()
            except Exception:
                LOGGER.exception("Terminal session cleanup pass failed")

    def _client(self):
        if self._docker_client is None:
            try:
                import docker
                self._docker_client = docker.from_env(timeout=5)
                self._docker_client.ping()
            except Exception as exc:
                raise RuntimeError(
                    "The isolated terminal container runtime is unavailable. "
                    "Start Docker and build the SecProbe terminal image."
                ) from exc
        return self._docker_client

    @staticmethod
    def _limits() -> tuple[int, int]:
        def bounded(name: str, default: int, maximum: int) -> int:
            try:
                value = int(os.environ.get(name, default))
            except (TypeError, ValueError):
                value = default
            return max(30, min(value, maximum))

        return (
            bounded("SECPROBE_TERMINAL_SESSION_TIMEOUT_SECONDS", SESSION_TIMEOUT_SECONDS, 2 * 60 * 60),
            bounded("SECPROBE_TERMINAL_IDLE_TIMEOUT_SECONDS", IDLE_TIMEOUT_SECONDS, 60 * 60),
        )

    def create_session(self, *, tenant_id: str, actor_id: str, user_label: str) -> TerminalSession:
        allowed_targets = self._allowed_targets()
        with self._lock:
            self.cleanup_expired()
            active = sum(
                session.actor_id == actor_id and not session.terminated
                for session in self._sessions.values()
            )
            pending = self._pending_by_actor.get(actor_id, 0)
            if active + pending >= MAX_SESSIONS_PER_USER:
                raise ValueError("The per-user terminal session limit has been reached.")
            self._pending_by_actor[actor_id] = pending + 1

        session_id = str(uuid.uuid4())
        workspace = f"/workspace/{session_id}"
        image = os.environ.get("SECPROBE_TERMINAL_IMAGE", DEFAULT_IMAGE)
        session_timeout, _ = self._limits()
        container = None
        egress_gateway = None
        try:
            client = self._client()
            try:
                client.images.get(image)
            except Exception as exc:
                if getattr(exc, "status_code", None) == 404:
                    raise RuntimeError(
                        f"Terminal image {image!r} is not built. "
                        "Build it with the documented Dockerfile before creating a session."
                    ) from exc
                raise
            network_mode = "none"
            if allowed_targets:
                egress_gateway = self._create_egress_gateway(
                    client,
                    image=image,
                    network=self._egress_network,
                    session_id=session_id,
                    tenant_id=tenant_id,
                    allowed_targets=allowed_targets,
                )
                network_mode = f"container:{egress_gateway.id}"
            container = client.containers.run(
                image,
                command=[
                    "timeout",
                    "--signal=KILL",
                    str(session_timeout),
                    "python3",
                    "-c",
                    "import time; time.sleep(1 << 30)",
                ],
                detach=True,
                auto_remove=True,
                init=True,
                read_only=True,
                network_mode=network_mode,
                mem_limit="256m",
                nano_cpus=500_000_000,
                pids_limit=64,
                cap_drop=["ALL"],
                security_opt=["no-new-privileges:true"],
                user="10001:10001",
                tmpfs={
                    "/workspace": "rw,noexec,nosuid,nodev,size=64m,uid=10001,gid=10001,mode=700",
                    "/tmp": "rw,noexec,nosuid,nodev,size=16m,mode=1777",
                    "/home/terminal": "rw,noexec,nosuid,nodev,size=16m,uid=10001,gid=10001,mode=700",
                },
                labels={
                    "secprobe.managed": "terminal",
                    "secprobe.session": session_id,
                    "secprobe.tenant": hashlib.sha256(tenant_id.encode("utf-8")).hexdigest(),
                },
            )
            workspace_result = container.exec_run(
                ["/bin/mkdir", "-m", "700", workspace],
                user="10001:10001",
            )
            if workspace_result.exit_code != 0:
                raise RuntimeError("The isolated terminal workspace could not be initialized.")
        except ValueError:
            self._discard_container(container, session_id, "invalid terminal container")
            self._discard_container(egress_gateway, session_id, "invalid terminal egress gateway")
            with self._lock:
                self._pending_by_actor[actor_id] -= 1
                if self._pending_by_actor[actor_id] == 0:
                    del self._pending_by_actor[actor_id]
            raise
        except Exception as exc:
            self._discard_container(container, session_id, "failed terminal container")
            self._discard_container(egress_gateway, session_id, "failed terminal egress gateway")
            with self._lock:
                self._pending_by_actor[actor_id] -= 1
                if self._pending_by_actor[actor_id] == 0:
                    del self._pending_by_actor[actor_id]
            if isinstance(exc, RuntimeError):
                raise
            raise RuntimeError(
                "Unable to create an isolated terminal container. "
                "Verify Docker is running and the SecProbe terminal image is built."
            ) from exc

        session = TerminalSession(
            session_id=session_id,
            container=container,
            egress_gateway=egress_gateway,
            tenant_id=tenant_id,
            actor_id=actor_id,
            user_label=user_label[:128],
            workspace=workspace,
            allowed_target_count=len(allowed_targets),
        )
        with self._lock:
            self._pending_by_actor[actor_id] -= 1
            if self._pending_by_actor[actor_id] == 0:
                del self._pending_by_actor[actor_id]
            self._sessions[session_id] = session
        return session

    @staticmethod
    def _allowed_targets() -> tuple[str, ...]:
        targets = TerminalService._parse_target_list(
            "SECPROBE_TERMINAL_ALLOWED_TARGETS",
            private_only=False,
        )
        private_targets = TerminalService._parse_target_list(
            "SECPROBE_TERMINAL_ALLOWED_PRIVATE_TARGETS",
            private_only=True,
        )
        targets.update(private_targets)
        if len(targets) > MAX_ALLOWED_TARGETS:
            raise RuntimeError(
                f"Terminal target allowlists cannot exceed {MAX_ALLOWED_TARGETS} addresses."
            )
        return tuple(sorted(targets))

    @staticmethod
    def _parse_target_list(name: str, *, private_only: bool) -> set[str]:
        configured = os.environ.get(name, "")
        targets: set[str] = set()
        for entry in configured.split(","):
            value = entry.strip()
            if not value:
                continue
            try:
                address = ipaddress.ip_address(value)
            except ValueError as exc:
                raise RuntimeError(
                    f"{name} must contain comma-separated exact IPv4 addresses, not hostnames or CIDRs."
                ) from exc
            if not isinstance(address, ipaddress.IPv4Address):
                raise RuntimeError(f"{name} supports IPv4 addresses only; IPv6 is disabled.")
            if (
                address.is_loopback
                or address.is_link_local
                or address.is_multicast
                or address.is_unspecified
                or address.is_reserved
            ):
                raise RuntimeError(
                    f"{name} contains prohibited special-use address {address}; "
                    "loopback, link-local/metadata, multicast, reserved and unspecified addresses are blocked."
                )
            is_rfc1918 = any(address in network for network in _RFC1918_NETWORKS)
            if private_only and not is_rfc1918:
                raise RuntimeError(
                    f"{name} accepts only exact RFC1918 private IPv4 addresses."
                )
            if not private_only and not address.is_global:
                raise RuntimeError(
                    f"{name} accepts only globally routable IPv4 addresses. "
                    "Use SECPROBE_TERMINAL_ALLOWED_PRIVATE_TARGETS for explicitly approved private hosts."
                )
            targets.add(str(address))
        return targets

    @staticmethod
    def _create_egress_gateway(
        client: Any,
        *,
        image: str,
        network: str,
        session_id: str,
        tenant_id: str,
        allowed_targets: tuple[str, ...],
    ) -> Any:
        gateway = client.containers.run(
            image,
            command=["sleep", "infinity"],
            detach=True,
            auto_remove=True,
            read_only=True,
            network_mode=network,
            mem_limit="32m",
            nano_cpus=100_000_000,
            pids_limit=16,
            cap_drop=["ALL"],
            cap_add=["NET_ADMIN"],
            security_opt=["no-new-privileges:true"],
            user="0:0",
            sysctls={
                "net.ipv6.conf.all.disable_ipv6": "1",
                "net.ipv6.conf.default.disable_ipv6": "1",
                "net.ipv4.ping_group_range": "10001 10001",
            },
            dns=["127.0.0.1"],
            tmpfs={"/tmp": "rw,noexec,nosuid,nodev,size=4m,mode=1777"},
            labels={
                "secprobe.managed": "terminal-egress",
                "secprobe.session": session_id,
                "secprobe.tenant": hashlib.sha256(tenant_id.encode("utf-8")).hexdigest(),
            },
        )
        rules = [
            "iptables -F OUTPUT",
            "iptables -P OUTPUT DROP",
            "iptables -A OUTPUT -o lo -j ACCEPT",
            "iptables -A OUTPUT -d 169.254.0.0/16 -j DROP",
            "iptables -F INPUT",
            "iptables -P INPUT DROP",
            "iptables -A INPUT -i lo -j ACCEPT",
            "iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
            "gateway=$(ip -4 route show default | awk 'NR == 1 {print $3}')",
            'if [ -n "$gateway" ]; then iptables -I OUTPUT 1 -d "$gateway/32" -j DROP; fi',
        ]
        rules.extend(
            f"iptables -A OUTPUT -d {address} -j ACCEPT"
            for address in allowed_targets
        )
        try:
            result = gateway.exec_run(
                ["/bin/sh", "-ec", "; ".join(rules)],
                user="0:0",
            )
            if result.exit_code != 0:
                raise RuntimeError("Could not apply the terminal target egress restrictions.")
        except Exception:
            TerminalService._discard_container(
                gateway,
                session_id,
                "unconfigured terminal egress gateway",
            )
            raise
        return gateway

    @staticmethod
    def _discard_container(container: Any | None, session_id: str, label: str) -> None:
        if container is None:
            return
        try:
            container.kill()
        except Exception:
            try:
                container.stop(timeout=1)
            except Exception:
                LOGGER.exception("Could not clean up %s for session %s", label, session_id)

    def get_owned_session(self, session_id: str, *, tenant_id: str, actor_id: str) -> TerminalSession | None:
        with self._lock:
            session = self._sessions.get(session_id)
            if (
                session is None
                or session.terminated
                or session.tenant_id != tenant_id
                or session.actor_id != actor_id
            ):
                return None
            return session

    def connect(self, session: TerminalSession, socket_id: str, emit_output) -> None:
        with session.lock:
            if session.terminated:
                raise ValueError("Terminal session has been terminated.")
            if session.socket_id and session.socket_id != socket_id:
                raise ValueError("Terminal session is already connected.")
            if session.attachment:
                return
            api = session.container.client.api
            exec_id = api.exec_create(
                session.container.id,
                [
                    "/bin/bash",
                    "--noprofile",
                    "--norc",
                    "-c",
                    f"ulimit -t {COMMAND_CPU_TIMEOUT_SECONDS}; "
                    "exec /bin/bash --noprofile --norc -i",
                ],
                stdin=True,
                stdout=True,
                stderr=True,
                tty=True,
                workdir=session.workspace,
                user="10001:10001",
                environment=[
                    "TERM=xterm-256color",
                    r"PS1=$(printf '\036SP_EXIT:%d\037' $?)secprobe:\w\$ ",
                    "HISTFILE=/dev/null",
                ],
            )
            session.exec_id = exec_id["Id"]
            session.attachment = api.exec_start(session.exec_id, detach=False, tty=True, socket=True)
            session.socket_id = socket_id
            session.last_activity = time.monotonic()
            session.reader = threading.Thread(
                target=self._read_output,
                args=(session, emit_output),
                daemon=True,
                name=f"terminal-{session.session_id[:8]}",
            )
            session.reader.start()

    def _read_output(self, session: TerminalSession, emit_output) -> None:
        stream = session.attachment
        try:
            raw_socket = getattr(stream, "_sock", stream)
            while not session.terminated:
                chunk = raw_socket.recv(4096)
                if not chunk:
                    break
                session.last_activity = time.monotonic()
                session.output_bytes += len(chunk)
                if session.output_bytes > MAX_OUTPUT_BYTES:
                    emit_output(session, {"type": "error", "message": "Terminal output limit reached; session terminated."})
                    self.terminate(session.session_id, reason="output_limit")
                    break
                session.stream_buffer.extend(chunk)
                clean = bytearray()
                while True:
                    marker = _EXIT_MARKER.search(session.stream_buffer)
                    if marker is None:
                        break
                    clean.extend(session.stream_buffer[:marker.start()])
                    if not session.prompt_ready:
                        session.prompt_ready = True
                        if session.socket_id:
                            emit_output(session, {"type": "ready"})
                    if session.pending_commands:
                        self._write_audit(
                            session,
                            session.pending_commands.popleft(),
                            int(marker.group(1)),
                        )
                    del session.stream_buffer[:marker.end()]
                marker_prefix = b"\x1eSP_EXIT:"
                pending_marker = session.stream_buffer.rfind(marker_prefix)
                if pending_marker >= 0:
                    clean.extend(session.stream_buffer[:pending_marker])
                    del session.stream_buffer[:pending_marker]
                else:
                    clean.extend(session.stream_buffer)
                    session.stream_buffer.clear()
                if clean and session.socket_id:
                    output_text = bytes(clean).decode("utf-8", errors="replace")
                    session.prompt_context = (session.prompt_context + output_text)[-256:]
                    if _SECRET_PROMPT.search(session.prompt_context):
                        session.suppress_next_input = True
                    emit_output(session, {"type": "output", "data": output_text})
        except Exception:
            if not session.terminated:
                LOGGER.exception("Terminal output stream failed for session %s", session.session_id)
        finally:
            if not session.terminated:
                self.terminate(session.session_id, reason="shell_exit")

    @staticmethod
    def _record_input(session: TerminalSession, data: str) -> None:
        for character in data:
            if character in ("\r", "\n"):
                command = session.command_buffer.decode("utf-8", errors="replace").strip()
                if command and not session.suppress_next_input:
                    session.pending_commands.append(redact_command(command)[:2048])
                session.command_buffer.clear()
                session.suppress_next_input = False
                session.prompt_context = ""
            elif character in ("\b", "\x7f"):
                if session.command_buffer:
                    session.command_buffer.pop()
            elif character >= " " and len(session.command_buffer) < 4096:
                session.command_buffer.extend(character.encode("utf-8"))

    def write_input(self, session: TerminalSession, data: str) -> None:
        encoded = data.encode("utf-8")
        if len(encoded) > MAX_INPUT_BYTES:
            raise ValueError("Terminal input exceeds the per-message limit.")
        if session.terminated or session.attachment is None:
            raise ValueError("Terminal session is not connected.")
        with session.lock:
            raw_socket = getattr(session.attachment, "_sock", session.attachment)
            sender = getattr(raw_socket, "sendall", None) or getattr(raw_socket, "send", None)
            if sender is None:
                raise RuntimeError("Terminal input stream is unavailable.")
            sender(encoded)
            self._record_input(session, data)
            session.last_activity = time.monotonic()

    def resize(self, session: TerminalSession, columns: int, rows: int) -> None:
        if not (1 <= columns <= 500 and 1 <= rows <= 300):
            raise ValueError("Terminal dimensions are outside the supported range.")
        if session.exec_id:
            session.container.client.api.exec_resize(session.exec_id, height=rows, width=columns)
        session.last_activity = time.monotonic()

    def terminate(self, session_id: str, *, reason: str = "user") -> bool:
        with self._lock:
            session = self._sessions.get(session_id)
            if session is None or session.terminated:
                return False
            session.terminated = True
            self._sessions.pop(session_id, None)
        try:
            if session.attachment:
                session.attachment.close()
        except (OSError, AttributeError):
            LOGGER.debug("Terminal attachment already closed for %s", session_id)
        try:
            session.container.kill()
        except Exception:
            try:
                session.container.stop(timeout=1)
            except Exception:
                LOGGER.exception("Could not stop terminal container for session %s", session_id)
        self._discard_container(
            session.egress_gateway,
            session.session_id,
            "terminal egress gateway",
        )
        if session.socket_id and self._on_terminate:
            try:
                self._on_terminate(session, reason)
            except Exception:
                LOGGER.exception("Could not notify terminal client for session %s", session_id)
        self._write_audit(session, f"[session {reason}]", None)
        return True

    def cleanup_expired(self) -> int:
        now = time.monotonic()
        session_timeout, idle_timeout = self._limits()
        with self._lock:
            expired = [
                session.session_id
                for session in self._sessions.values()
                if now - session.created_at >= session_timeout
                or now - session.last_activity >= idle_timeout
            ]
        return sum(self.terminate(session_id, reason="timeout") for session_id in expired)

    def disconnect_socket(self, socket_id: str) -> int:
        with self._lock:
            session_ids = [
                session.session_id
                for session in self._sessions.values()
                if session.socket_id == socket_id
            ]
        return sum(self.terminate(session_id, reason="disconnect") for session_id in session_ids)

    def _write_audit(self, session: TerminalSession, command: str, exit_code: int | None) -> None:
        safe_command = redact_command(command)[:2048]
        timestamp = datetime.now(timezone.utc).isoformat()
        try:
            self.audit_path.parent.mkdir(parents=True, exist_ok=True)
            connection = sqlite3.connect(self.audit_path, timeout=5)
            try:
                if os.name != "nt":
                    os.chmod(self.audit_path, 0o600)
                connection.execute(
                    """CREATE TABLE IF NOT EXISTS terminal_audit (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp TEXT NOT NULL,
                        user TEXT NOT NULL,
                        tenant TEXT NOT NULL,
                        session_id TEXT NOT NULL,
                        command TEXT NOT NULL,
                        exit_code INTEGER
                    )"""
                )
                connection.execute(
                    "INSERT INTO terminal_audit "
                    "(timestamp,user,tenant,session_id,command,exit_code) VALUES (?,?,?,?,?,?)",
                    (
                        timestamp,
                        session.user_label,
                        session.tenant_id,
                        session.session_id,
                        safe_command,
                        exit_code,
                    ),
                )
                connection.commit()
            finally:
                connection.close()
        except sqlite3.Error:
            LOGGER.exception("Could not persist terminal audit event for %s", session.session_id)
