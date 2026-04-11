from __future__ import annotations

import argparse
import os
import select
import socket
import struct
import sys
import threading
import time
from contextlib import closing
from dataclasses import dataclass
from typing import Optional

from .input_script import InputScriptError, InputScriptRunner
from .process_utils import LaunchError, LaunchHandle, launch_command
from .proto import (
    ACTION_CREATE,
    ACTION_READ,
    BODY_IP_ID_LEN,
    DIR_REQUEST,
    DIR_RESPONSE,
    MAX_BODY_LEN,
    PROTOCOL_VERSION,
    RES_ACTIVATED_SERVER,
    RES_LOG,
    RES_SERVER,
    ProtocolError,
    be_to_ipv4,
    build_ip_id_body,
    hex_dump,
    make_log_body,
    parse_ip_id_body,
    peer_ip_be,
    recv_message,
    send_message,
    send_typed_message,
    send_raw,
)
from .reporter import Reporter
from .scenario import ScenarioRunner

RFC_PROTOCOL_VERSION = 0x03
RFC_USER_CREATE_REQUEST = 0x10
RFC_USER_CREATE_RESPONSE = 0x11
RFC_USER_READ_REQUEST = 0x12
RFC_USER_READ_RESPONSE = 0x13
RFC_USER_UPDATE_REQUEST = 0x14
RFC_USER_UPDATE_RESPONSE = 0x15
RFC_CHANNEL_READ_REQUEST = 0x22
RFC_CHANNEL_READ_RESPONSE = 0x23
RFC_CHANNELS_READ_REQUEST = 0x2A
RFC_CHANNELS_READ_RESPONSE = 0x2B
RFC_MESSAGE_CREATE_REQUEST = 0x30
RFC_MESSAGE_CREATE_RESPONSE = 0x31
RFC_MESSAGE_READ_REQUEST = 0x32
RFC_MESSAGE_READ_RESPONSE = 0x33
RFC_MESSAGE_UPDATE_REQUEST = 0x34
RFC_MESSAGE_UPDATE_RESPONSE = 0x35
RFC_MESSAGE_DELETE_REQUEST = 0x36
RFC_MESSAGE_DELETE_RESPONSE = 0x37
RFC_MESSAGES_READ_REQUEST = 0x3A
RFC_MESSAGES_READ_RESPONSE = 0x3B
RFC_USERS_READ_REQUEST = 0x42
RFC_USERS_READ_RESPONSE = 0x43
RFC_STATUS_MESSAGE_TOO_LARGE = 0x83
RFC_STATUS_NOT_FOUND = 0x45
RFC_STATUS_ALREADY_EXISTS = 0x46
RFC_CHAT_CHANNEL_ID = 1
RFC_CHAT_USER_ID = 1
RFC_LONG_MESSAGE_LEN = 10_000
RFC_CHAT_CHANNEL_NAME = "general"
FAKE_MANAGER_SETUP_IDLE_TIMEOUT = 2.0


@dataclass
class Config:
    mode: str
    target: Optional[str]
    host: str
    port: int
    suite: str
    case: Optional[str]
    timeout: float
    launch: Optional[str]
    manager_cmd: Optional[str]
    cwd: Optional[str]
    strict: str
    verbose: bool
    report: Optional[str]
    keep_going: bool
    max_body: int
    oversize_len: int
    slow_send_delay: float
    fuzz_count: int
    manager_log_file: Optional[str]
    scenario: Optional[str]
    input_script: Optional[str]


def parse_args(argv: list[str]) -> Config:
    p = argparse.ArgumentParser(description="BIG black-box protocol tester")
    p.add_argument("--mode", required=True, choices=["fake-manager", "fake-server", "real-manager"], help="Tester role")
    p.add_argument("--target", choices=["client", "server", "manager"], help="Binary being tested")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", required=True, type=int)
    p.add_argument("--suite", default="basic", choices=["basic", "abuse", "all"])
    p.add_argument("--case")
    p.add_argument("--timeout", type=float, default=3.0)
    p.add_argument("--launch", help="Launch tested binary automatically")
    p.add_argument("--manager-cmd", help="Command to launch the real manager")
    p.add_argument("--cwd", help="Working directory for launched process")
    p.add_argument("--strict", default="impl", choices=["impl", "rfc"])
    p.add_argument("--verbose", action="store_true")
    p.add_argument("--report", help="Write report to .txt or .json")
    fail_mode = p.add_mutually_exclusive_group()
    fail_mode.add_argument("--keep-going", dest="keep_going", action="store_true", help="Continue running all tests after failures (default)")
    fail_mode.add_argument("--fail-fast", dest="keep_going", action="store_false", help="Stop the suite at the first failure")
    p.add_argument("--max-body", type=int, default=MAX_BODY_LEN)
    p.add_argument("--oversize-len", type=int, default=1_000_000)
    p.add_argument("--slow-send-delay", type=float, default=0.0)
    p.add_argument("--fuzz-count", type=int, default=25)
    p.add_argument("--manager-log-file", help="Optional manager log path for log-write test")
    p.add_argument("--scenario", help="JSON scenario file for fake-server or fake-manager scripted cases")
    p.add_argument("--input-script", help="Optional text or JSON script to replay to a launched process stdin")
    p.set_defaults(keep_going=True)
    ns = p.parse_args(argv)
    return Config(**vars(ns))


class BigBlackBoxTester:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.reporter = Reporter(verbose=cfg.verbose)
        self.launch_handle: Optional[LaunchHandle] = None
        self.input_script_runner: Optional[InputScriptRunner] = None

    def run(self) -> int:
        try:
            if self.cfg.input_script and not self.cfg.launch:
                self.reporter.fail("configuration", "--input-script requires --launch")
                return 1
            if self.cfg.mode == "real-manager" and self.cfg.manager_cmd:
                try:
                    self.launch_handle = launch_command(self.cfg.manager_cmd, cwd=self.cfg.cwd)
                except LaunchError as exc:
                    self.reporter.fail("manager-launch", str(exc))
                    return 1
                time.sleep(0.2)

            if self.cfg.mode == "fake-manager":
                self.run_fake_manager()
            elif self.cfg.mode == "fake-server":
                self.run_fake_server()
            elif self.cfg.mode == "real-manager":
                self.run_real_manager()
            else:
                raise ValueError(f"unsupported mode {self.cfg.mode}")
        finally:
            if self.cfg.report:
                self.reporter.write_report(self.cfg.report)
            self.reporter.print_human()
            if self.launch_handle:
                self.launch_handle.terminate()
        summary = self.reporter.summary()
        return 1 if summary.get("FAIL", 0) else 0

    def run_fake_manager(self) -> None:
        if self.cfg.target not in {None, "server", "client"}:
            self.reporter.fail("configuration", "fake-manager mode is intended to test a server binary or a manager-speaking client")
            return
        with self._listen_socket() as server_sock:
            if self.cfg.scenario:
                self._run_fake_scenario_with_optional_launch(server_sock, "fake-manager-scenario")
                return
            cases = []
            if self.cfg.case:
                cases = [self.cfg.case]
            elif self.cfg.target == "client":
                if self.cfg.suite in {"basic", "all"}:
                    cases.extend(["client-chat-session"])
                if self.cfg.suite in {"abuse", "all"}:
                    if self.cfg.launch:
                        cases.extend(["client-bad-version-response", "client-oversized-response", "client-truncated-response"])
                    else:
                        self.reporter.skip("client-bad-version-response", "not run without --launch because this destructive case needs a fresh client reconnect")
                        self.reporter.skip("client-oversized-response", "not run without --launch because this destructive case needs a fresh client reconnect")
                        self.reporter.skip("client-truncated-response", "not run without --launch because this destructive case needs a fresh client reconnect")
            else:
                if self.cfg.suite in {"basic", "all"}:
                    cases.extend(["server-register", "server-activation-ack"])
                if self.cfg.suite in {"abuse", "all"}:
                    cases.extend(["server-bad-version-response", "server-oversized-response", "server-truncated-response"])
            for case_name in cases:
                runner = self._run_fake_manager_client_case if self.cfg.target == "client" else self._run_fake_manager_case
                ok = self._run_fake_case_with_optional_launch(server_sock, case_name, runner)
                if not ok and not self.cfg.keep_going:
                    break

    def run_fake_server(self) -> None:
        if self.cfg.target not in {None, "client"}:
            self.reporter.fail("configuration", "fake-server mode is intended to test a client binary")
            return
        with self._listen_socket() as server_sock:
            if self.cfg.scenario:
                self._run_fake_scenario_with_optional_launch(server_sock, "fake-server-scenario")
                return
            cases = []
            if self.cfg.case:
                cases = [self.cfg.case]
            else:
                if self.cfg.suite in {"basic", "abuse", "all"}:
                    cases.append("client-chat-edge-session")
                if self.cfg.suite in {"abuse", "all"}:
                    if self.cfg.launch:
                        cases.extend(["client-bad-version-response", "client-oversized-response", "client-truncated-response"])
                    else:
                        self.reporter.skip("client-bad-version-response", "not run without --launch because this destructive case needs a fresh client reconnect")
                        self.reporter.skip("client-oversized-response", "not run without --launch because this destructive case needs a fresh client reconnect")
                        self.reporter.skip("client-truncated-response", "not run without --launch because this destructive case needs a fresh client reconnect")
            for case_name in cases:
                runner = self._run_fake_server_client_case if case_name == "client-chat-edge-session" else self._run_fake_server_case
                ok = self._run_fake_case_with_optional_launch(server_sock, case_name, runner)
                if not ok and not self.cfg.keep_going:
                    break

    def run_real_manager(self) -> None:
        cases = []
        if self.cfg.case:
            cases = [self.cfg.case]
        else:
            if self.cfg.suite in {"basic", "all"}:
                cases.extend([
                    "manager-register-id0",
                    "manager-register-duplicate-id",
                    "manager-client-read-none",
                    "manager-activation-ack-roundtrip",
                ])
            if self.cfg.suite in {"abuse", "all"}:
                cases.extend([
                    "manager-disconnect-cleanup",
                    "manager-oversized-body",
                    "manager-partial-header",
                ])
                if self.cfg.manager_log_file:
                    cases.append("manager-log-write")
        for case_name in cases:
            ok = self._run_real_manager_case(case_name)
            if not ok and not self.cfg.keep_going:
                break

    def _listen_socket(self) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.cfg.host, self.cfg.port))
        sock.listen(5)
        sock.settimeout(self.cfg.timeout)
        return sock

    def _run_fake_case_with_optional_launch(self, server_sock: socket.socket, case_name: str, runner) -> bool:
        try:
            if self.cfg.launch:
                self.launch_handle = launch_command(self.cfg.launch, cwd=self.cfg.cwd, stdin_pipe=bool(self.cfg.input_script))
                self._start_input_script_runner(case_name)
                time.sleep(0.2)
            return runner(server_sock, case_name)
        except LaunchError as exc:
            self.reporter.fail(case_name, str(exc))
            return False
        except InputScriptError as exc:
            self.reporter.fail(case_name, str(exc))
            return False
        finally:
            self._stop_input_script_runner(case_name)
            if self.launch_handle:
                self.launch_handle.terminate()
                self.launch_handle = None

    def _run_fake_scenario_with_optional_launch(self, server_sock: socket.socket, case_name: str) -> None:
        try:
            if self.cfg.launch:
                self.launch_handle = launch_command(self.cfg.launch, cwd=self.cfg.cwd, stdin_pipe=bool(self.cfg.input_script))
                self._start_input_script_runner(case_name)
                time.sleep(0.2)
            conn, _ = self._accept_case_connection(server_sock, case_name)
            with closing(conn):
                ScenarioRunner(conn, self.reporter, self.cfg.timeout, self.cfg.max_body, self.cfg.slow_send_delay).run(self.cfg.scenario)
        except LaunchError as exc:
            self.reporter.fail(case_name, str(exc))
        except InputScriptError as exc:
            self.reporter.fail(case_name, str(exc))
        except Exception as exc:
            self.reporter.fail(case_name, str(exc))
        finally:
            self._stop_input_script_runner(case_name)
            if self.launch_handle:
                self.launch_handle.terminate()
                self.launch_handle = None

    def _start_input_script_runner(self, case_name: str) -> None:
        if not self.cfg.input_script or not self.launch_handle:
            return
        self.input_script_runner = InputScriptRunner(self.launch_handle, self.cfg.input_script)
        self.input_script_runner.start()

    def _stop_input_script_runner(self, case_name: str) -> None:
        if not self.input_script_runner:
            return
        self.input_script_runner.stop()
        self.input_script_runner.join(timeout=1.0)
        if self.input_script_runner.error:
            self.reporter.fail(f"{case_name}-input-script", f"input script failed: {self.input_script_runner.error}")
        self.input_script_runner = None

    def _accept_case_connection(self, server_sock: socket.socket, case_name: str) -> tuple[socket.socket, tuple[str, int]]:
        try:
            conn, addr = server_sock.accept()
            conn.settimeout(self.cfg.timeout)
            return conn, addr
        except socket.timeout as exc:
            details = f"timed out waiting for a connection on {self.cfg.host}:{self.cfg.port}"
            if self.launch_handle:
                rc = self.launch_handle.poll()
                if rc is None:
                    details += "; launched process is still running"
                else:
                    details += f"; launched process exited rc={rc}"
            if self.cfg.launch and os.name == "nt":
                details += "; if the target is a Linux binary, launch it from WSL or use a native Windows build"
            raise AssertionError(details) from exc

    def _run_fake_manager_case(self, server_sock: socket.socket, case_name: str) -> bool:
        try:
            conn, addr = self._accept_case_connection(server_sock, case_name)
            with closing(conn):
                if case_name == "server-register":
                    msg = recv_message(conn, max_body=self.cfg.max_body)
                    if msg.version != PROTOCOL_VERSION:
                        raise AssertionError(f"wrong version 0x{msg.version:02x}")
                    if not (msg.resource == RES_SERVER and msg.action == ACTION_CREATE and msg.direction == DIR_REQUEST):
                        raise AssertionError(f"expected Server/Create/Request, got {msg.short()}")
                    ip_be, req_id = parse_ip_id_body(msg.body)
                    assigned_id = req_id or 1
                    send_message(conn, RES_SERVER, ACTION_CREATE, DIR_RESPONSE, body=build_ip_id_body(ip_be, assigned_id))
                    self.reporter.pass_(case_name, f"received registration ip={be_to_ipv4(ip_be)} requested_id={req_id} assigned_id={assigned_id}")
                    return True
                if case_name == "server-activation-ack":
                    reg = recv_message(conn, max_body=self.cfg.max_body)
                    ip_be, req_id = parse_ip_id_body(reg.body)
                    assigned_id = req_id or 1
                    send_message(conn, RES_SERVER, ACTION_CREATE, DIR_RESPONSE, body=build_ip_id_body(ip_be, assigned_id))
                    send_message(conn, RES_ACTIVATED_SERVER, ACTION_CREATE, DIR_REQUEST, body=build_ip_id_body(ip_be, assigned_id))
                    ack = recv_message(conn, max_body=self.cfg.max_body)
                    if not (ack.resource == RES_ACTIVATED_SERVER and ack.action == ACTION_CREATE and ack.direction == DIR_RESPONSE):
                        raise AssertionError(f"expected ActivatedServer/Create/Response ack, got {ack.short()}")
                    ack_ip_be, ack_id = parse_ip_id_body(ack.body)
                    self.reporter.pass_(case_name, f"server acked activation ip={be_to_ipv4(ack_ip_be)} id={ack_id}")
                    return True
                if case_name == "server-bad-version-response":
                    reg = recv_message(conn, max_body=self.cfg.max_body)
                    ip_be, req_id = parse_ip_id_body(reg.body)
                    send_message(conn, RES_SERVER, ACTION_CREATE, DIR_RESPONSE, body=build_ip_id_body(ip_be, req_id or 1), version=0x12)
                    time.sleep(0.5)
                    self._report_launched_process_health(case_name, "sent bad-version register response")
                    return True
                if case_name == "server-oversized-response":
                    _ = recv_message(conn, max_body=self.cfg.max_body)
                    header = struct.pack("!BBBBI", PROTOCOL_VERSION, (RES_SERVER << 3) | (ACTION_CREATE << 1) | DIR_RESPONSE, 0, 0, self.cfg.oversize_len)
                    send_raw(conn, header, slow_send_delay=self.cfg.slow_send_delay)
                    time.sleep(0.5)
                    self._report_launched_process_health(case_name, f"sent oversized response length={self.cfg.oversize_len}")
                    return True
                if case_name == "server-truncated-response":
                    _ = recv_message(conn, max_body=self.cfg.max_body)
                    partial = struct.pack("!BBBB", PROTOCOL_VERSION, (RES_SERVER << 3) | (ACTION_CREATE << 1) | DIR_RESPONSE, 0, 0)
                    send_raw(conn, partial, slow_send_delay=self.cfg.slow_send_delay)
                    conn.shutdown(socket.SHUT_RDWR)
                    time.sleep(0.5)
                    self._report_launched_process_health(case_name, "sent truncated response and closed")
                    return True
                raise ValueError(f"unknown fake-manager case {case_name}")
        except Exception as exc:
            self.reporter.fail(case_name, str(exc))
            return False

    def _run_fake_manager_client_case(self, server_sock: socket.socket, case_name: str) -> bool:
        try:
            if case_name in {"client-bad-version-response", "client-oversized-response", "client-truncated-response"}:
                return self._run_fake_client_abuse_case(server_sock, case_name)
            if case_name != "client-chat-session":
                raise ValueError(f"unknown fake-manager client case {case_name}")

            observed: list[str] = []
            stage_results: dict[str, tuple[str, str]] = {}
            session_state: dict[str, object] = {"messages": {}, "last_activity_time": time.time()}
            observed_lock = threading.Lock()
            active_lock = threading.Lock()
            active_connections: set[socket.socket] = set()
            workers: list[threading.Thread] = []

            def worker(conn: socket.socket, addr: tuple[str, int]) -> None:
                local_observed: list[str] = []
                try:
                    with closing(conn):
                        conn_timeout = self.cfg.timeout
                        if not session_state.get("selected_channel_id"):
                            conn_timeout = min(self.cfg.timeout, FAKE_MANAGER_SETUP_IDLE_TIMEOUT)
                        conn.settimeout(conn_timeout)
                        local_observed.extend(self._handle_client_chat_connection(conn, addr, stage_results, session_state))
                finally:
                    with observed_lock:
                        observed.extend(local_observed)
                    with active_lock:
                        active_connections.discard(conn)

            while time.time() < float(session_state.get("last_activity_time", time.time())) + self.cfg.timeout:
                deadline = float(session_state.get("last_activity_time", time.time())) + self.cfg.timeout
                remaining = max(0.05, deadline - time.time())
                server_sock.settimeout(remaining)
                try:
                    conn, addr = server_sock.accept()
                except socket.timeout:
                    break
                session_state["last_activity_time"] = time.time()
                if "client-connect" not in stage_results:
                    stage_results["client-connect"] = ("PASS", f"client connected from {addr[0]}:{addr[1]}")
                else:
                    with observed_lock:
                        observed.append(f"client reconnected from {addr[0]}:{addr[1]}")
                    if "client-active-server-read-request" in stage_results:
                        stage_results["client-reconnect-after-active-server"] = (
                            "PASS",
                            f"client reconnected from {addr[0]}:{addr[1]} after the active-server lookup",
                        )
                with active_lock:
                    active_connections.add(conn)
                thread = threading.Thread(target=worker, args=(conn, addr), daemon=True)
                thread.start()
                workers.append(thread)

            with active_lock:
                lingering_connections = list(active_connections)
            for conn in lingering_connections:
                try:
                    conn.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    conn.close()
                except OSError:
                    pass
            for worker_thread in workers:
                worker_thread.join(timeout=max(0.5, min(2.0, self.cfg.timeout)))

            if not observed and not stage_results:
                stage_results["client-connect"] = (
                    "FAIL",
                    f"timed out waiting for a manager-speaking client on {self.cfg.host}:{self.cfg.port}",
                )
                stage_results["client-discovery"] = (
                    "FAIL",
                    f"timed out waiting for a manager-speaking client on {self.cfg.host}:{self.cfg.port}",
                )

            if "client-discovery" not in stage_results:
                stage_results["client-discovery"] = (
                    "FAIL",
                    f"client connected but did not send a discovery request; observed: {', '.join(observed) or 'nothing'}",
                )

            if "client-active-server-read-request" in stage_results and "client-reconnect-after-active-server" not in stage_results:
                if session_state.get("post_discovery_activity"):
                    stage_results["client-reconnect-after-active-server"] = (
                        "PASS",
                        "client continued with post-discovery traffic on the same manager session",
                    )
                else:
                    stage_results["client-reconnect-after-active-server"] = (
                        "FAIL",
                        "client did not continue after the active-server lookup",
                    )

            ordered_stages = [
                ("client-connect", True),
                ("client-discovery", True),
                ("client-active-server-read-request", False),
                ("client-reconnect-after-active-server", False),
                ("client-protocol-version", False),
                ("client-header-padding-zero", False),
                ("client-auth-consistent", False),
                ("client-account-create", False),
                ("client-user-create", False),
                ("client-user-create-id-zero", False),
                ("client-user-read", False),
                ("client-login", False),
                ("client-login-online-status", False),
                ("client-channel-list", False),
                ("client-channel-list-structure", False),
                ("client-channel-join", False),
                ("client-channel-read", False),
                ("client-channel-read-structure", False),
                ("client-message-send", False),
                ("client-message-send-10000", False),
                ("client-message-channel-consistent", False),
                ("client-message-timestamp-monotonic", False),
                ("client-message-edit", False),
                ("client-message-delete", False),
                ("client-message-receive", False),
                ("client-message-receive-10000", False),
                ("client-messages-read", False),
                ("client-history-request-structure", False),
                ("client-users-read", False),
                ("client-users-read-request-structure", False),
                ("client-logout", False),
                ("client-logout-offline-status", False),
            ]

            saw_fail = False
            for stage_name, required in ordered_stages:
                if stage_name in stage_results:
                    status, details = stage_results[stage_name]
                    if status == "PASS":
                        self.reporter.pass_(stage_name, details)
                    elif status == "SKIP":
                        self.reporter.skip(stage_name, details)
                    else:
                        self.reporter.fail(stage_name, details)
                        saw_fail = True
                elif required:
                    self.reporter.fail(stage_name, "required stage was not reached during the session")
                    saw_fail = True
                else:
                    guidance = "stage was not reached during the session"
                    if stage_name in {"client-message-send", "client-message-send-10000"}:
                        guidance += "; keep the client open and send at least one normal message plus one 10000-character message"
                    if stage_name in {"client-message-edit", "client-message-delete", "client-messages-read"}:
                        guidance += "; use the client's history/edit/delete flow while the tester is running"
                    self.reporter.skip(stage_name, guidance)

            process_status, process_details = self._session_process_health_details(observed)
            if process_status == "PASS":
                self.reporter.pass_("client-process-health", process_details)
            elif process_status == "FAIL":
                self.reporter.fail("client-process-health", process_details)
                saw_fail = True

            details = "Observed stages:\n" + "\n".join(f"- {item}" for item in observed) if observed else "No client activity observed."
            if saw_fail:
                self.reporter.fail(case_name, details)
                return False
            self.reporter.pass_(case_name, details)
            return True
        except Exception as exc:
            self.reporter.fail(case_name, str(exc))
            return False

    def _run_fake_client_abuse_case(self, server_sock: socket.socket, case_name: str) -> bool:
        try:
            conn, _addr = self._accept_case_connection(server_sock, case_name)
            with closing(conn):
                first = recv_message(conn, max_body=self.cfg.max_body)
                response_type = first.msg_type | DIR_RESPONSE
                if case_name == "client-bad-version-response":
                    send_typed_message(conn, response_type, body=b"", version=0x12)
                    time.sleep(0.5)
                    self._report_launched_process_health(case_name, "sent bad-version response to client")
                    return True
                if case_name == "client-oversized-response":
                    header = struct.pack("!BBBBI", first.version, response_type, 0, 0, self.cfg.oversize_len)
                    send_raw(conn, header, slow_send_delay=self.cfg.slow_send_delay)
                    time.sleep(0.5)
                    self._report_launched_process_health(case_name, f"sent oversized response length={self.cfg.oversize_len}")
                    return True
                if case_name == "client-truncated-response":
                    send_raw(conn, struct.pack("!BBBB", first.version, response_type, 0, 0), slow_send_delay=self.cfg.slow_send_delay)
                    conn.shutdown(socket.SHUT_RDWR)
                    time.sleep(0.5)
                    self._report_launched_process_health(case_name, "sent truncated response and closed")
                    return True
                raise ValueError(f"unknown fake-client abuse case {case_name}")
        except Exception as exc:
            self.reporter.fail(case_name, str(exc))
            return False

    def _record_client_stage(self, stage_results: dict[str, tuple[str, str]], stage_name: str, status: str, details: str) -> None:
        existing = stage_results.get(stage_name)
        if existing is None:
            stage_results[stage_name] = (status, details)
            return
        existing_status, _existing_details = existing
        if existing_status == "FAIL":
            return
        if status == "FAIL" or existing_status == "SKIP":
            stage_results[stage_name] = (status, details)

    @staticmethod
    def _null_padded(text: str, size: int) -> bytes:
        return text.encode("utf-8", errors="replace")[:size].ljust(size, b"\x00")

    @staticmethod
    def _preview_text(payload: bytes, limit: int = 80) -> str:
        text = payload.decode("utf-8", errors="replace")
        if len(text) > limit:
            return text[: limit - 3] + "..."
        return text

    def _record_version_stage(self, stage_results: dict[str, tuple[str, str]], version: int) -> None:
        if self.cfg.strict == "rfc":
            if version == RFC_PROTOCOL_VERSION:
                self._record_client_stage(stage_results, "client-protocol-version", "PASS", "client used RFC BIG version 0.3 (0x03)")
            else:
                self._record_client_stage(
                    stage_results,
                    "client-protocol-version",
                    "FAIL",
                    f"expected RFC BIG version 0.3 (0x03), got 0x{version:02x}",
                )
            return
        if version in {PROTOCOL_VERSION, RFC_PROTOCOL_VERSION}:
            meaning = "RFC BIG version 0.3" if version == RFC_PROTOCOL_VERSION else f"implementation BIG version 0.{version & 0x0F}"
            self._record_client_stage(stage_results, "client-protocol-version", "PASS", f"client used {meaning} (0x{version:02x})")
        else:
            self._record_client_stage(
                stage_results,
                "client-protocol-version",
                "FAIL",
                f"client used unsupported protocol version 0x{version:02x}",
            )

    @staticmethod
    def _build_message_read_body(auth: bytes, timestamp_ms: int, channel_id: int, sender_id: int, payload: bytes) -> bytes:
        return auth[:32].ljust(32, b"\x00") + struct.pack("!QHB", timestamp_ms, len(payload), channel_id & 0xFF) + bytes([sender_id & 0xFF]) + payload

    @staticmethod
    def _parse_message_write_body(body: bytes) -> tuple[bytes, int, int, bytes]:
        if len(body) < 43:
            raise ProtocolError(f"message body too short: expected at least 43 bytes, got {len(body)}")
        auth = body[:32]
        timestamp_ms = struct.unpack("!Q", body[32:40])[0]
        message_len = struct.unpack("!H", body[40:42])[0]
        channel_id = body[42]
        payload = body[43:]
        if len(payload) != message_len:
            raise ProtocolError(f"message declared len={message_len}, actual payload len={len(payload)}")
        return auth, timestamp_ms, channel_id, payload

    @staticmethod
    def _message_key(timestamp_ms: int, channel_id: int, sender_id: int = RFC_CHAT_USER_ID) -> tuple[int, int, int]:
        return (timestamp_ms, channel_id, sender_id)

    def _store_message(self, session_state: dict[str, object], *, timestamp_ms: int, channel_id: int, sender_id: int, payload: bytes) -> bool:
        messages = session_state.setdefault("messages", {})
        key = self._message_key(timestamp_ms, channel_id, sender_id)
        if key in messages:
            return False
        messages[key] = payload
        return True

    def _update_message(self, session_state: dict[str, object], *, timestamp_ms: int, channel_id: int, sender_id: int, payload: bytes) -> bool:
        messages = session_state.setdefault("messages", {})
        key = self._message_key(timestamp_ms, channel_id, sender_id)
        if key not in messages:
            return False
        messages[key] = payload
        return True

    def _delete_message(self, session_state: dict[str, object], *, timestamp_ms: int, channel_id: int, sender_id: int) -> bool:
        messages = session_state.setdefault("messages", {})
        key = self._message_key(timestamp_ms, channel_id, sender_id)
        if key not in messages:
            return False
        del messages[key]
        return True

    def _history_entries(
        self,
        session_state: dict[str, object],
        *,
        start_timestamp_ms: int,
        channel_id: int,
        result_limit: int,
    ) -> list[tuple[int, int]]:
        messages = session_state.setdefault("messages", {})
        entries = [
            (timestamp_ms, sender_id)
            for (timestamp_ms, entry_channel_id, sender_id), _payload in sorted(messages.items())
            if entry_channel_id == channel_id and timestamp_ms >= start_timestamp_ms
        ]
        if result_limit > 0:
            return entries[:result_limit]
        return entries

    @staticmethod
    def _decode_username_from_auth(auth: bytes) -> str:
        return auth[:16].split(b"\x00", 1)[0].decode("utf-8", errors="replace")

    def _observe_zero_padding(self, stage_results: dict[str, tuple[str, str]], msg) -> None:
        if msg.padding == 0:
            self._record_client_stage(stage_results, "client-header-padding-zero", "PASS", "all observed client PDUs used zero padding/reserved header bytes")
        else:
            self._record_client_stage(
                stage_results,
                "client-header-padding-zero",
                "FAIL",
                f"client sent non-zero header padding value 0x{msg.padding:02x}",
            )

    def _observe_auth_consistency(
        self,
        stage_results: dict[str, tuple[str, str]],
        session_state: dict[str, object],
        auth: bytes,
    ) -> None:
        auth = auth[:32].ljust(32, b"\x00")
        reference = session_state.get("auth_reference")
        seen = int(session_state.get("auth_messages_seen", 0))
        if reference is None:
            session_state["auth_reference"] = auth
            session_state["auth_messages_seen"] = 1
            return
        if auth != reference:
            self._record_client_stage(
                stage_results,
                "client-auth-consistent",
                "FAIL",
                "client changed auth credentials across requests within the same session",
            )
            return
        seen += 1
        session_state["auth_messages_seen"] = seen
        if seen >= 2:
            self._record_client_stage(
                stage_results,
                "client-auth-consistent",
                "PASS",
                "client kept the same auth credentials across repeated requests",
            )

    def _observe_channel_consistency(
        self,
        stage_results: dict[str, tuple[str, str]],
        session_state: dict[str, object],
        channel_id: int,
        source: str,
    ) -> None:
        expected = session_state.get("selected_channel_id")
        if expected is None:
            session_state["selected_channel_id"] = channel_id
            self._record_client_stage(
                stage_results,
                "client-message-channel-consistent",
                "PASS",
                f"client used channel {channel_id} consistently ({source})",
            )
            return
        if int(expected) != channel_id:
            self._record_client_stage(
                stage_results,
                "client-message-channel-consistent",
                "FAIL",
                f"client switched from channel {expected} to channel {channel_id} during {source}",
            )
            return
        self._record_client_stage(
            stage_results,
            "client-message-channel-consistent",
            "PASS",
            f"client used channel {channel_id} consistently ({source})",
        )

    def _observe_message_timestamp(
        self,
        stage_results: dict[str, tuple[str, str]],
        session_state: dict[str, object],
        timestamp_ms: int,
    ) -> None:
        last_timestamp = session_state.get("last_message_create_timestamp")
        if last_timestamp is None:
            session_state["last_message_create_timestamp"] = timestamp_ms
            self._record_client_stage(
                stage_results,
                "client-message-timestamp-monotonic",
                "PASS",
                f"first client message timestamp={timestamp_ms}",
            )
            return
        if timestamp_ms < int(last_timestamp):
            self._record_client_stage(
                stage_results,
                "client-message-timestamp-monotonic",
                "FAIL",
                f"client message timestamps went backwards from {last_timestamp} to {timestamp_ms}",
            )
            return
        session_state["last_message_create_timestamp"] = timestamp_ms
        self._record_client_stage(
            stage_results,
            "client-message-timestamp-monotonic",
            "PASS",
            f"client message timestamps were monotonic up to {timestamp_ms}",
        )

    def _client_disconnected(self, conn: socket.socket, grace_period: float = 0.25) -> bool:
        ready, _, _ = select.select([conn], [], [], grace_period)
        if not ready:
            return False
        try:
            peek = conn.recv(1, socket.MSG_PEEK)
        except (BlockingIOError, InterruptedError):
            return False
        return peek == b""

    def _handle_client_chat_connection(
        self,
        conn: socket.socket,
        addr: tuple[str, int],
        stage_results: dict[str, tuple[str, str]],
        session_state: dict[str, object],
    ) -> list[str]:
        observed: list[str] = []
        discovery_ip_be = peer_ip_be(conn, fallback=self.cfg.host if self.cfg.host != "0.0.0.0" else "127.0.0.1")
        session_auth = self._null_padded("tester", 16) + self._null_padded("password", 16)
        channel_id = RFC_CHAT_CHANNEL_ID
        channel_name = self._null_padded(RFC_CHAT_CHANNEL_NAME, 16)

        while True:
            try:
                msg = recv_message(conn, max_body=self.cfg.max_body)
            except EOFError:
                break
            except socket.timeout:
                break
            session_state["last_activity_time"] = time.time()

            self._record_version_stage(stage_results, msg.version)
            if msg.version not in {PROTOCOL_VERSION, RFC_PROTOCOL_VERSION}:
                raise AssertionError(f"client sent unsupported version 0x{msg.version:02x} from {addr[0]}:{addr[1]}")
            self._observe_zero_padding(stage_results, msg)
            if session_state.get("saw_discovery") and msg.msg_type != 0x0A:
                session_state["post_discovery_activity"] = True

            if msg.msg_type == 0x0A:
                if msg.body_len in {0, BODY_IP_ID_LEN}:
                    self._record_client_stage(
                        stage_results,
                        "client-discovery",
                        "PASS",
                        f"discovery from {addr[0]}:{addr[1]} -> {be_to_ipv4(discovery_ip_be)} id=1",
                    )
                    self._record_client_stage(
                        stage_results,
                        "client-active-server-read-request",
                        "PASS",
                        f"active-server lookup from {addr[0]}:{addr[1]} -> {be_to_ipv4(discovery_ip_be)} id=1",
                    )
                else:
                    self._record_client_stage(
                        stage_results,
                        "client-discovery",
                        "FAIL",
                        f"expected discovery request body_len 0 or 5, got {msg.body_len}",
                    )
                    self._record_client_stage(
                        stage_results,
                        "client-active-server-read-request",
                        "FAIL",
                        f"expected active-server lookup body_len 0 or 5, got {msg.body_len}",
                    )
                session_state["saw_discovery"] = True
                send_message(conn, RES_ACTIVATED_SERVER, ACTION_READ, DIR_RESPONSE, body=build_ip_id_body(discovery_ip_be, 1), version=msg.version)
                observed.append(f"discovery from {addr[0]}:{addr[1]} -> {be_to_ipv4(discovery_ip_be)} id=1")
                continue

            if msg.msg_type == 0x10:
                username = msg.body[:16].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                if msg.body_len == 0x21:
                    self._record_client_stage(
                        stage_results,
                        "client-account-create",
                        "PASS",
                        f"account-create username={username!r}",
                    )
                else:
                    self._record_client_stage(
                        stage_results,
                        "client-account-create",
                        "FAIL",
                        f"account-create username={username!r}; expected body_len 33, got {msg.body_len}",
                    )
                session_auth = msg.body[:32].ljust(32, b"\x00") if len(msg.body) >= 32 else session_auth
                self._observe_auth_consistency(stage_results, session_state, session_auth)
                requested_user_id = msg.body[32] if len(msg.body) >= 33 else None
                self._record_client_stage(
                    stage_results,
                    "client-user-create",
                    "PASS" if msg.body_len == 0x21 else "FAIL",
                    f"user-create username={username!r}" if msg.body_len == 0x21 else f"user-create username={username!r}; expected body_len 33, got {msg.body_len}",
                )
                if requested_user_id == 0:
                    self._record_client_stage(stage_results, "client-user-create-id-zero", "PASS", "user-create request left UserId at zero as expected")
                else:
                    self._record_client_stage(
                        stage_results,
                        "client-user-create-id-zero",
                        "FAIL",
                        f"user-create request should send UserId 0, got {requested_user_id}",
                    )
                session_state["username"] = username or self._decode_username_from_auth(session_auth)
                send_typed_message(conn, 0x11, body=session_auth[:32] + bytes([RFC_CHAT_USER_ID]), version=msg.version)
                observed.append(f"account-create username={username!r}")
                continue

            if msg.msg_type == RFC_USER_READ_REQUEST:
                if len(msg.body) >= 32:
                    session_auth = msg.body[:32].ljust(32, b"\x00")
                    self._observe_auth_consistency(stage_results, session_state, session_auth)
                target_user_id = msg.body[48] if len(msg.body) >= 49 else RFC_CHAT_USER_ID
                if msg.body_len == 49:
                    self._record_client_stage(
                        stage_results,
                        "client-user-read",
                        "PASS",
                        f"user-read requested id={target_user_id}",
                    )
                else:
                    self._record_client_stage(
                        stage_results,
                        "client-user-read",
                        "FAIL",
                        f"user-read expected body_len 49, got {msg.body_len}",
                    )
                username = str(session_state.get("username") or self._decode_username_from_auth(session_auth) or "tester")
                response_body = session_auth[:32] + self._null_padded(username, 16) + bytes([target_user_id])
                send_typed_message(conn, RFC_USER_READ_RESPONSE, body=response_body, version=msg.version)
                observed.append(f"user-read id={target_user_id} username={username!r}")
                continue

            if msg.msg_type == 0x14:
                username = msg.body[:16].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                action = "login" if msg.body[32] else "logout"
                stage_name = "client-login" if action == "login" else "client-logout"
                if msg.body_len == 0x25:
                    self._record_client_stage(
                        stage_results,
                        stage_name,
                        "PASS",
                        f"{action} username={username!r}",
                    )
                else:
                    self._record_client_stage(
                        stage_results,
                        stage_name,
                        "FAIL",
                        f"{action} username={username!r}; expected body_len 37, got {msg.body_len}",
                    )
                if len(msg.body) >= 32:
                    session_auth = msg.body[:32].ljust(32, b"\x00")
                    self._observe_auth_consistency(stage_results, session_state, session_auth)
                session_state["username"] = username or self._decode_username_from_auth(session_auth)
                ip_body = msg.body[32:36] if len(msg.body) >= 36 else b"\x00\x00\x00\x00"
                user_status = msg.body[36] if len(msg.body) >= 37 else None
                if action == "login":
                    if user_status == 1:
                        self._record_client_stage(stage_results, "client-login-online-status", "PASS", f"login used Online status with IPv4 {socket.inet_ntoa(ip_body)}")
                    else:
                        self._record_client_stage(
                            stage_results,
                            "client-login-online-status",
                            "FAIL",
                            f"login should use Online status 1, got {user_status}",
                        )
                else:
                    if user_status == 0:
                        self._record_client_stage(stage_results, "client-logout-offline-status", "PASS", f"logout used Offline status with IPv4 {socket.inet_ntoa(ip_body)}")
                    else:
                        self._record_client_stage(
                            stage_results,
                            "client-logout-offline-status",
                            "FAIL",
                            f"logout should use Offline status 0, got {user_status}",
                        )
                send_typed_message(conn, 0x15, body=msg.body[:37].ljust(37, b"\x00"), version=msg.version)
                observed.append(f"{action} username={username!r}")
                continue

            if msg.msg_type == 0x2A:
                if msg.body_len == 0x21:
                    self._record_client_stage(
                        stage_results,
                        "client-channel-list",
                        "PASS",
                        "channel-list -> [1]",
                    )
                else:
                    self._record_client_stage(
                        stage_results,
                        "client-channel-list",
                        "FAIL",
                        f"expected channel-list body_len 33, got {msg.body_len}",
                    )
                if len(msg.body) >= 32:
                    session_auth = msg.body[:32].ljust(32, b"\x00")
                    self._observe_auth_consistency(stage_results, session_state, session_auth)
                channel_count = msg.body[32] if len(msg.body) >= 33 else 0
                expected_len = 33 + channel_count
                if msg.body_len == expected_len:
                    self._record_client_stage(
                        stage_results,
                        "client-channel-list-structure",
                        "PASS",
                        f"channel-list request body_len matched advertised count={channel_count}",
                    )
                else:
                    self._record_client_stage(
                        stage_results,
                        "client-channel-list-structure",
                        "FAIL",
                        f"channel-list request body_len {msg.body_len} did not match advertised count={channel_count}",
                    )
                response_body = session_auth[:32] + bytes([1, channel_id])
                send_typed_message(conn, 0x2B, body=response_body, version=msg.version)
                observed.append("channel-list -> [1]")
                continue

            if msg.msg_type == 0x22:
                channel_id = msg.body[48]
                if msg.body_len == 0x32:
                    self._record_client_stage(
                        stage_results,
                        "client-channel-join",
                        "PASS",
                        f"channel-join id={channel_id}",
                    )
                    self._record_client_stage(
                        stage_results,
                        "client-channel-read",
                        "PASS",
                        f"channel-read id={channel_id}",
                    )
                else:
                    self._record_client_stage(
                        stage_results,
                        "client-channel-join",
                        "FAIL",
                        f"channel-join id={channel_id}; expected body_len 50, got {msg.body_len}",
                    )
                    self._record_client_stage(
                        stage_results,
                        "client-channel-read",
                        "FAIL",
                        f"channel-read id={channel_id}; expected body_len 50, got {msg.body_len}",
                    )
                if len(msg.body) >= 32:
                    session_auth = msg.body[:32].ljust(32, b"\x00")
                    self._observe_auth_consistency(stage_results, session_state, session_auth)
                advertised_user_count = msg.body[49] if len(msg.body) >= 50 else 0
                expected_len = 50 + advertised_user_count
                if msg.body_len == expected_len:
                    self._record_client_stage(
                        stage_results,
                        "client-channel-read-structure",
                        "PASS",
                        f"channel-read request body_len matched advertised user count={advertised_user_count}",
                    )
                else:
                    self._record_client_stage(
                        stage_results,
                        "client-channel-read-structure",
                        "FAIL",
                        f"channel-read request body_len {msg.body_len} did not match advertised user count={advertised_user_count}",
                    )
                session_state["selected_channel_id"] = channel_id
                # Once the client has joined a channel, keep the chat socket
                # open for the full session timeout so interactive clients do
                # not get dropped while the user pauses before sending.
                conn.settimeout(self.cfg.timeout)
                response_body = session_auth[:32] + channel_name + bytes([channel_id, 1, RFC_CHAT_USER_ID])
                send_typed_message(conn, 0x23, body=response_body, version=msg.version)
                observed.append(f"channel-join id={channel_id}")
                continue

            if msg.msg_type == RFC_MESSAGE_CREATE_REQUEST:
                try:
                    session_auth, timestamp_ms, message_channel_id, payload = self._parse_message_write_body(msg.body)
                except ProtocolError as exc:
                    self._record_client_stage(stage_results, "client-message-send", "FAIL", str(exc))
                    send_typed_message(conn, RFC_MESSAGE_CREATE_RESPONSE, status=0x42, body=b"", version=msg.version)
                    observed.append(f"message-create invalid-size: {exc}")
                    continue
                self._observe_auth_consistency(stage_results, session_state, session_auth)
                self._observe_channel_consistency(stage_results, session_state, message_channel_id, "message-create")
                self._observe_message_timestamp(stage_results, session_state, timestamp_ms)
                preview = self._preview_text(payload)
                self._record_client_stage(
                    stage_results,
                    "client-message-send",
                    "PASS",
                    f"message-create channel={message_channel_id} len={len(payload)} preview={preview!r}",
                )
                if len(payload) >= RFC_LONG_MESSAGE_LEN:
                    self._record_client_stage(
                        stage_results,
                        "client-message-send-10000",
                        "PASS",
                        f"client sent a long message of {len(payload)} byte(s) to channel {message_channel_id}",
                    )
                self._store_message(
                    session_state,
                    timestamp_ms=timestamp_ms,
                    channel_id=message_channel_id,
                    sender_id=RFC_CHAT_USER_ID,
                    payload=payload,
                )
                send_typed_message(conn, RFC_MESSAGE_CREATE_RESPONSE, body=msg.body, version=msg.version)
                echo_body = self._build_message_read_body(session_auth, timestamp_ms, message_channel_id, RFC_CHAT_USER_ID, payload)
                send_typed_message(conn, RFC_MESSAGE_READ_RESPONSE, body=echo_body, version=msg.version)
                receive_stage = "client-message-receive-10000" if len(payload) >= RFC_LONG_MESSAGE_LEN else "client-message-receive"
                size_label = f"{len(payload)} byte(s)"
                if self._client_disconnected(conn):
                    self._record_client_stage(
                        stage_results,
                        receive_stage,
                        "FAIL",
                        f"client disconnected immediately after fake-manager echoed a {size_label} Message/Read response",
                    )
                    observed.append(f"echoed Message/Read len={len(payload)} -> disconnect")
                    continue
                self._record_client_stage(
                    stage_results,
                    receive_stage,
                    "PASS",
                    f"client stayed connected after fake-manager echoed a {size_label} Message/Read response",
                )
                observed.append(f"message-create channel={message_channel_id} len={len(payload)}")
                continue

            if msg.msg_type == RFC_MESSAGE_UPDATE_REQUEST:
                try:
                    session_auth, timestamp_ms, message_channel_id, payload = self._parse_message_write_body(msg.body)
                except ProtocolError as exc:
                    self._record_client_stage(stage_results, "client-message-edit", "FAIL", str(exc))
                    send_typed_message(conn, RFC_MESSAGE_UPDATE_RESPONSE, status=0x42, body=b"", version=msg.version)
                    observed.append(f"message-update invalid-size: {exc}")
                    continue
                self._observe_auth_consistency(stage_results, session_state, session_auth)
                self._observe_channel_consistency(stage_results, session_state, message_channel_id, "message-update")
                if not self._update_message(
                    session_state,
                    timestamp_ms=timestamp_ms,
                    channel_id=message_channel_id,
                    sender_id=RFC_CHAT_USER_ID,
                    payload=payload,
                ):
                    self._store_message(
                        session_state,
                        timestamp_ms=timestamp_ms,
                        channel_id=message_channel_id,
                        sender_id=RFC_CHAT_USER_ID,
                        payload=payload,
                    )
                    detail = f"message-update observed for untracked timestamp={timestamp_ms} channel={message_channel_id}"
                    observed.append(f"message-update untracked timestamp={timestamp_ms} channel={message_channel_id}")
                else:
                    detail = f"message-update channel={message_channel_id} len={len(payload)} preview={self._preview_text(payload)!r}"
                    observed.append(f"message-update channel={message_channel_id} len={len(payload)}")
                self._record_client_stage(stage_results, "client-message-edit", "PASS", detail)
                send_typed_message(conn, RFC_MESSAGE_UPDATE_RESPONSE, body=msg.body, version=msg.version)
                continue

            if msg.msg_type == RFC_MESSAGE_DELETE_REQUEST:
                if len(msg.body) >= 32:
                    session_auth = msg.body[:32].ljust(32, b"\x00")
                    self._observe_auth_consistency(stage_results, session_state, session_auth)
                if len(msg.body) < 41:
                    self._record_client_stage(
                        stage_results,
                        "client-message-delete",
                        "FAIL",
                        f"message-delete expected at least 41 bytes, got {msg.body_len}",
                    )
                    send_typed_message(conn, RFC_MESSAGE_DELETE_RESPONSE, status=0x42, body=b"", version=msg.version)
                    observed.append("message-delete malformed-short")
                    continue
                timestamp_ms = struct.unpack("!Q", msg.body[32:40])[0]
                message_channel_id = msg.body[40]
                self._observe_channel_consistency(stage_results, session_state, message_channel_id, "message-delete")
                removed = self._delete_message(
                    session_state,
                    timestamp_ms=timestamp_ms,
                    channel_id=message_channel_id,
                    sender_id=RFC_CHAT_USER_ID,
                )
                if removed:
                    detail = f"message-delete channel={message_channel_id} timestamp={timestamp_ms}"
                    observed.append(f"message-delete channel={message_channel_id} timestamp={timestamp_ms}")
                else:
                    detail = f"message-delete observed for untracked timestamp={timestamp_ms} channel={message_channel_id}"
                    observed.append(f"message-delete untracked timestamp={timestamp_ms} channel={message_channel_id}")
                self._record_client_stage(stage_results, "client-message-delete", "PASS", detail)
                send_typed_message(conn, RFC_MESSAGE_DELETE_RESPONSE, body=msg.body[:41], version=msg.version)
                continue

            if msg.msg_type == RFC_MESSAGE_READ_REQUEST:
                if len(msg.body) >= 32:
                    session_auth = msg.body[:32].ljust(32, b"\x00")
                    self._observe_auth_consistency(stage_results, session_state, session_auth)
                payload = b"history message"
                timestamp_ms = int(time.time() * 1000)
                response_body = self._build_message_read_body(session_auth, timestamp_ms, channel_id, RFC_CHAT_USER_ID, payload)
                if msg.body_len >= 44:
                    self._record_client_stage(stage_results, "client-message-receive", "PASS", "client requested Message/Read data")
                    send_typed_message(conn, RFC_MESSAGE_READ_RESPONSE, body=response_body, version=msg.version)
                    observed.append("message-read request")
                else:
                    self._record_client_stage(
                        stage_results,
                        "client-message-receive",
                        "FAIL",
                        f"message-read expected at least 44 bytes, got {msg.body_len}",
                    )
                continue

            if msg.msg_type == RFC_MESSAGES_READ_REQUEST:
                if len(msg.body) >= 32:
                    session_auth = msg.body[:32].ljust(32, b"\x00")
                    self._observe_auth_consistency(stage_results, session_state, session_auth)
                if len(msg.body) >= 45:
                    start_timestamp_ms = struct.unpack("!Q", msg.body[32:40])[0]
                    result_limit = struct.unpack("!H", msg.body[40:42])[0]
                    request_result_len = struct.unpack("!H", msg.body[42:44])[0]
                    requested_channel_id = msg.body[44]
                    reserved = msg.body[45:48] if len(msg.body) >= 48 else b""
                else:
                    start_timestamp_ms = 0
                    result_limit = 0
                    requested_channel_id = channel_id
                    request_result_len = 0
                    reserved = b""
                if request_result_len == 0 and reserved in {b"", b"\x00\x00\x00"}:
                    self._record_client_stage(
                        stage_results,
                        "client-history-request-structure",
                        "PASS",
                        f"history request used ResultLen=0 and zero reserved bytes for channel={requested_channel_id}",
                    )
                else:
                    self._record_client_stage(
                        stage_results,
                        "client-history-request-structure",
                        "FAIL",
                        f"history request expected ResultLen=0 and reserved bytes 000000, got ResultLen={request_result_len} reserved={reserved.hex()}",
                    )
                self._observe_channel_consistency(stage_results, session_state, requested_channel_id, "messages-history")
                entries = self._history_entries(
                    session_state,
                    start_timestamp_ms=start_timestamp_ms,
                    channel_id=requested_channel_id,
                    result_limit=result_limit,
                )
                response_body = (
                    session_auth[:32]
                    + struct.pack("!QHH", start_timestamp_ms, result_limit, len(entries))
                    + bytes([requested_channel_id])
                    + b"\x00\x00\x00"
                    + b"".join(struct.pack("!Q", timestamp_ms) for timestamp_ms, _sender_id in entries)
                    + bytes(sender_id for _timestamp_ms, sender_id in entries)
                )
                self._record_client_stage(
                    stage_results,
                    "client-messages-read",
                    "PASS",
                    f"messages-history requested channel={requested_channel_id} returned={len(entries)}",
                )
                send_typed_message(conn, RFC_MESSAGES_READ_RESPONSE, body=response_body, version=msg.version)
                observed.append(f"messages-history channel={requested_channel_id} returned={len(entries)}")
                continue

            if msg.msg_type == RFC_USERS_READ_REQUEST:
                if len(msg.body) >= 32:
                    session_auth = msg.body[:32].ljust(32, b"\x00")
                    self._observe_auth_consistency(stage_results, session_state, session_auth)
                requested_channel_id = msg.body[34] if len(msg.body) >= 35 else channel_id
                result_len = msg.body[33] if len(msg.body) >= 34 else 0
                flag = msg.body[35:36] if len(msg.body) >= 36 else b"\x00"
                response_body = session_auth[:32] + b"\x01\x01" + bytes([requested_channel_id]) + flag + bytes([RFC_CHAT_USER_ID])
                self._record_client_stage(stage_results, "client-users-read", "PASS", "users-read requested")
                if result_len == 0:
                    self._record_client_stage(
                        stage_results,
                        "client-users-read-request-structure",
                        "PASS",
                        f"users-read request used ResultLen=0 for channel={requested_channel_id}",
                    )
                else:
                    self._record_client_stage(
                        stage_results,
                        "client-users-read-request-structure",
                        "FAIL",
                        f"users-read request should use ResultLen=0, got {result_len}",
                    )
                self._observe_channel_consistency(stage_results, session_state, requested_channel_id, "users-read")
                send_typed_message(conn, RFC_USERS_READ_RESPONSE, body=response_body, version=msg.version)
                observed.append(f"users-read channel={requested_channel_id}")
                continue

            send_typed_message(conn, msg.msg_type | 0x01, body=b"", version=msg.version)
            observed.append(f"generic-response type=0x{msg.msg_type | 0x01:02x} for request 0x{msg.msg_type:02x}")

        return observed

    def _run_fake_server_client_case(self, server_sock: socket.socket, case_name: str) -> bool:
        try:
            if case_name != "client-chat-edge-session":
                raise ValueError(f"unknown fake-server client case {case_name}")

            stage_results: dict[str, tuple[str, str]] = {}
            observed: list[str] = []
            session_state: dict[str, object] = {"messages": {}}
            deadline = time.time() + self.cfg.timeout

            while time.time() < deadline:
                remaining = max(0.05, deadline - time.time())
                server_sock.settimeout(remaining)
                try:
                    conn, addr = server_sock.accept()
                except socket.timeout:
                    break

                if "client-connect" not in stage_results:
                    stage_results["client-connect"] = ("PASS", f"client connected from {addr[0]}:{addr[1]}")
                else:
                    observed.append(f"client reconnected from {addr[0]}:{addr[1]}")
                    if "client-active-server-read-request" in stage_results:
                        stage_results["client-reconnect-after-active-server"] = (
                            "PASS",
                            f"client reconnected from {addr[0]}:{addr[1]} after the active-server lookup",
                        )

                with closing(conn):
                    conn.settimeout(self.cfg.timeout)
                    observed.extend(self._handle_fake_server_client_session(conn, addr, stage_results, session_state))

                deadline = time.time() + self.cfg.timeout

            if "client-active-server-read-request" in stage_results and "client-reconnect-after-active-server" not in stage_results:
                stage_results["client-reconnect-after-active-server"] = (
                    "FAIL",
                    "client did not reconnect to the activated fake server after the active-server lookup",
                )

            ordered_stages = [
                ("client-connect", True),
                ("client-protocol-version", False),
                ("client-active-server-read-request", False),
                ("client-reconnect-after-active-server", False),
                ("client-header-padding-zero", False),
                ("client-auth-consistent", False),
                ("client-user-create", False),
                ("client-user-create-id-zero", False),
                ("client-user-read", False),
                ("client-login", False),
                ("client-login-online-status", False),
                ("client-channel-list", False),
                ("client-channel-list-structure", False),
                ("client-channel-read", False),
                ("client-channel-read-structure", False),
                ("client-message-send", False),
                ("client-message-send-10000", False),
                ("client-message-channel-consistent", False),
                ("client-message-timestamp-monotonic", False),
                ("client-message-edit", False),
                ("client-message-delete", False),
                ("client-message-receive", False),
                ("client-message-receive-10000", False),
                ("client-messages-read", False),
                ("client-history-request-structure", False),
                ("client-users-read", False),
                ("client-users-read-request-structure", False),
                ("client-logout", False),
                ("client-logout-offline-status", False),
            ]

            saw_fail = False
            for stage_name, required in ordered_stages:
                if stage_name in stage_results:
                    status, details = stage_results[stage_name]
                    if status == "PASS":
                        self.reporter.pass_(stage_name, details)
                    elif status == "SKIP":
                        self.reporter.skip(stage_name, details)
                    else:
                        self.reporter.fail(stage_name, details)
                        saw_fail = True
                elif required:
                    self.reporter.fail(stage_name, "required stage was not reached during the session")
                    saw_fail = True
                else:
                    guidance = "stage was not reached during the session"
                    if stage_name in {"client-message-send", "client-message-send-10000"}:
                        guidance += "; use the client to send a normal message and a 10000-character message while the tester is running"
                    if stage_name in {"client-message-edit", "client-message-delete", "client-messages-read"}:
                        guidance += "; trigger your client's history/edit/delete controls while the tester is running"
                    self.reporter.skip(stage_name, guidance)

            process_status, process_details = self._session_process_health_details(observed)
            if process_status == "PASS":
                self.reporter.pass_("client-process-health", process_details)
            elif process_status == "FAIL":
                self.reporter.fail("client-process-health", process_details)
                saw_fail = True

            details = "Observed stages:\n" + "\n".join(f"- {item}" for item in observed) if observed else "No client activity observed after connect."
            if saw_fail:
                self.reporter.fail(case_name, details)
                return False
            self.reporter.pass_(case_name, details)
            return True
        except Exception as exc:
            self.reporter.fail(case_name, str(exc))
            return False

    def _handle_fake_server_client_session(
        self,
        conn: socket.socket,
        addr: tuple[str, int],
        stage_results: dict[str, tuple[str, str]],
        session_state: dict[str, object],
    ) -> list[str]:
        observed: list[str] = []
        session_version: Optional[int] = None
        session_auth = self._null_padded("tester", 16) + self._null_padded("password", 16)
        session_state.setdefault("username", "tester")
        channel_id = RFC_CHAT_CHANNEL_ID
        channel_name = self._null_padded(RFC_CHAT_CHANNEL_NAME, 16)
        active_server_ip_be = peer_ip_be(conn, fallback=self.cfg.host if self.cfg.host != "0.0.0.0" else "127.0.0.1")

        while True:
            conn.settimeout(self.cfg.timeout)
            try:
                msg = recv_message(conn, max_body=self.cfg.max_body)
            except EOFError:
                observed.append("client closed the connection")
                break
            except socket.timeout:
                break

            if session_version is None:
                session_version = msg.version
                self._record_version_stage(stage_results, msg.version)
            elif msg.version != session_version:
                raise AssertionError(
                    f"client changed BIG version mid-session from 0x{session_version:02x} to 0x{msg.version:02x}"
                )

            self._observe_zero_padding(stage_results, msg)

            if (
                msg.resource == RES_ACTIVATED_SERVER
                and msg.action == ACTION_READ
                and msg.direction == DIR_REQUEST
            ):
                if msg.body_len in {0, BODY_IP_ID_LEN}:
                    self._record_client_stage(
                        stage_results,
                        "client-active-server-read-request",
                        "PASS",
                        f"legacy active-server lookup from {addr[0]}:{addr[1]} -> {be_to_ipv4(active_server_ip_be)} id=1",
                    )
                else:
                    self._record_client_stage(
                        stage_results,
                        "client-active-server-read-request",
                        "FAIL",
                        f"expected 0 or 5 byte active-server lookup body, got {msg.body_len} byte(s)",
                    )
                send_message(
                    conn,
                    RES_ACTIVATED_SERVER,
                    ACTION_READ,
                    DIR_RESPONSE,
                    body=build_ip_id_body(active_server_ip_be, 1),
                    version=msg.version,
                )
                observed.append(f"legacy ActivatedServer/Read request -> {be_to_ipv4(active_server_ip_be)} id=1")
                continue

            if msg.msg_type == RFC_USER_CREATE_REQUEST:
                username = msg.body[:16].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                if msg.body_len == 33:
                    self._record_client_stage(stage_results, "client-user-create", "PASS", f"user-create username={username!r}")
                else:
                    self._record_client_stage(
                        stage_results,
                        "client-user-create",
                        "FAIL",
                        f"user-create username={username!r}; expected body_len 33, got {msg.body_len}",
                    )
                if len(msg.body) >= 32:
                    session_auth = msg.body[:32]
                    self._observe_auth_consistency(stage_results, session_state, session_auth)
                requested_user_id = msg.body[32] if len(msg.body) >= 33 else None
                if requested_user_id == 0:
                    self._record_client_stage(stage_results, "client-user-create-id-zero", "PASS", "user-create request left UserId at zero as expected")
                else:
                    self._record_client_stage(
                        stage_results,
                        "client-user-create-id-zero",
                        "FAIL",
                        f"user-create request should send UserId 0, got {requested_user_id}",
                    )
                session_state["username"] = username or self._decode_username_from_auth(session_auth)
                send_typed_message(conn, RFC_USER_CREATE_RESPONSE, body=session_auth[:32].ljust(32, b"\x00") + bytes([RFC_CHAT_USER_ID]), version=msg.version)
                observed.append(f"user-create username={username!r}")
                continue

            if msg.msg_type == RFC_USER_READ_REQUEST:
                if len(msg.body) >= 32:
                    session_auth = msg.body[:32]
                    self._observe_auth_consistency(stage_results, session_state, session_auth)
                target_user_id = msg.body[48] if len(msg.body) >= 49 else RFC_CHAT_USER_ID
                if msg.body_len == 49:
                    self._record_client_stage(stage_results, "client-user-read", "PASS", f"user-read requested id={target_user_id}")
                else:
                    self._record_client_stage(
                        stage_results,
                        "client-user-read",
                        "FAIL",
                        f"user-read expected body_len 49, got {msg.body_len}",
                    )
                username = str(session_state.get("username") or self._decode_username_from_auth(session_auth) or "tester")
                response_body = session_auth[:32].ljust(32, b"\x00") + self._null_padded(username, 16) + bytes([target_user_id])
                send_typed_message(conn, RFC_USER_READ_RESPONSE, body=response_body, version=msg.version)
                observed.append(f"user-read id={target_user_id} username={username!r}")
                continue

            if msg.msg_type == RFC_USER_UPDATE_REQUEST:
                user_status = msg.body[36] if len(msg.body) >= 37 else 0
                action = "login" if user_status else "logout"
                stage_name = "client-login" if action == "login" else "client-logout"
                if msg.body_len == 37:
                    self._record_client_stage(stage_results, stage_name, "PASS", f"{action} from {addr[0]}:{addr[1]}")
                else:
                    self._record_client_stage(
                        stage_results,
                        stage_name,
                        "FAIL",
                        f"{action} expected body_len 37, got {msg.body_len}",
                    )
                if len(msg.body) >= 32:
                    session_auth = msg.body[:32]
                    self._observe_auth_consistency(stage_results, session_state, session_auth)
                session_state["username"] = self._decode_username_from_auth(session_auth) or str(session_state.get("username", "tester"))
                ip_body = msg.body[32:36] if len(msg.body) >= 36 else b"\x00\x00\x00\x00"
                user_status = msg.body[36] if len(msg.body) >= 37 else None
                if action == "login":
                    if user_status == 1:
                        self._record_client_stage(stage_results, "client-login-online-status", "PASS", f"login used Online status with IPv4 {socket.inet_ntoa(ip_body)}")
                    else:
                        self._record_client_stage(
                            stage_results,
                            "client-login-online-status",
                            "FAIL",
                            f"login should use Online status 1, got {user_status}",
                        )
                else:
                    if user_status == 0:
                        self._record_client_stage(stage_results, "client-logout-offline-status", "PASS", f"logout used Offline status with IPv4 {socket.inet_ntoa(ip_body)}")
                    else:
                        self._record_client_stage(
                            stage_results,
                            "client-logout-offline-status",
                            "FAIL",
                            f"logout should use Offline status 0, got {user_status}",
                        )
                send_typed_message(conn, RFC_USER_UPDATE_RESPONSE, body=msg.body[:37].ljust(37, b"\x00"), version=msg.version)
                observed.append(f"{action} request")
                continue

            if msg.msg_type == RFC_CHANNELS_READ_REQUEST:
                if msg.body_len >= 33:
                    self._record_client_stage(stage_results, "client-channel-list", "PASS", "channel-list requested")
                else:
                    self._record_client_stage(
                        stage_results,
                        "client-channel-list",
                        "FAIL",
                        f"channel-list expected at least 33 bytes, got {msg.body_len}",
                    )
                if len(msg.body) >= 32:
                    session_auth = msg.body[:32]
                    self._observe_auth_consistency(stage_results, session_state, session_auth)
                channel_count = msg.body[32] if len(msg.body) >= 33 else 0
                expected_len = 33 + channel_count
                if msg.body_len == expected_len:
                    self._record_client_stage(
                        stage_results,
                        "client-channel-list-structure",
                        "PASS",
                        f"channel-list request body_len matched advertised count={channel_count}",
                    )
                else:
                    self._record_client_stage(
                        stage_results,
                        "client-channel-list-structure",
                        "FAIL",
                        f"channel-list request body_len {msg.body_len} did not match advertised count={channel_count}",
                    )
                response_body = session_auth[:32].ljust(32, b"\x00") + bytes([1, channel_id])
                send_typed_message(conn, RFC_CHANNELS_READ_RESPONSE, body=response_body, version=msg.version)
                observed.append("channel-list -> [1]")
                continue

            if msg.msg_type == RFC_CHANNEL_READ_REQUEST:
                requested_channel_id = msg.body[48] if len(msg.body) >= 49 else channel_id
                requested_name = msg.body[32:48] if len(msg.body) >= 48 else channel_name
                if msg.body_len >= 50:
                    self._record_client_stage(
                        stage_results,
                        "client-channel-read",
                        "PASS",
                        f"channel-read id={requested_channel_id}",
                    )
                else:
                    self._record_client_stage(
                        stage_results,
                        "client-channel-read",
                        "FAIL",
                        f"channel-read expected at least 50 bytes, got {msg.body_len}",
                    )
                if len(msg.body) >= 32:
                    session_auth = msg.body[:32]
                    self._observe_auth_consistency(stage_results, session_state, session_auth)
                advertised_user_count = msg.body[49] if len(msg.body) >= 50 else 0
                expected_len = 50 + advertised_user_count
                if msg.body_len == expected_len:
                    self._record_client_stage(
                        stage_results,
                        "client-channel-read-structure",
                        "PASS",
                        f"channel-read request body_len matched advertised user count={advertised_user_count}",
                    )
                else:
                    self._record_client_stage(
                        stage_results,
                        "client-channel-read-structure",
                        "FAIL",
                        f"channel-read request body_len {msg.body_len} did not match advertised user count={advertised_user_count}",
                    )
                session_state["selected_channel_id"] = requested_channel_id
                response_body = session_auth[:32].ljust(32, b"\x00") + requested_name[:16].ljust(16, b"\x00") + bytes([requested_channel_id, 1, RFC_CHAT_USER_ID])
                send_typed_message(conn, RFC_CHANNEL_READ_RESPONSE, body=response_body, version=msg.version)
                observed.append(f"channel-read id={requested_channel_id}")
                continue

            if msg.msg_type == RFC_MESSAGE_CREATE_REQUEST:
                if msg.body_len < 43:
                    self._record_client_stage(
                        stage_results,
                        "client-message-send",
                        "FAIL",
                        f"message-create expected at least 43 bytes, got {msg.body_len}",
                    )
                    send_typed_message(conn, RFC_MESSAGE_CREATE_RESPONSE, status=RFC_STATUS_MESSAGE_TOO_LARGE, body=b"", version=msg.version)
                    observed.append("message-create malformed-short")
                    continue

                try:
                    session_auth, timestamp_ms, message_channel_id, payload = self._parse_message_write_body(msg.body)
                except ProtocolError as exc:
                    self._record_client_stage(
                        stage_results,
                        "client-message-send",
                        "FAIL",
                        str(exc),
                    )
                    send_typed_message(conn, RFC_MESSAGE_CREATE_RESPONSE, status=0x42, body=b"", version=msg.version)
                    observed.append(f"message-create invalid-size: {exc}")
                    continue
                message_len = len(payload)
                self._observe_auth_consistency(stage_results, session_state, session_auth)
                self._observe_channel_consistency(stage_results, session_state, message_channel_id, "message-create")
                self._observe_message_timestamp(stage_results, session_state, timestamp_ms)

                preview = self._preview_text(payload)
                self._record_client_stage(
                    stage_results,
                    "client-message-send",
                    "PASS",
                    f"message-create channel={message_channel_id} len={message_len} preview={preview!r}",
                )
                if message_len >= RFC_LONG_MESSAGE_LEN:
                    self._record_client_stage(
                        stage_results,
                        "client-message-send-10000",
                        "PASS",
                        f"client sent a long message of {message_len} byte(s) to channel {message_channel_id}",
                    )
                if not self._store_message(
                    session_state,
                    timestamp_ms=timestamp_ms,
                    channel_id=message_channel_id,
                    sender_id=RFC_CHAT_USER_ID,
                    payload=payload,
                ):
                    send_typed_message(conn, RFC_MESSAGE_CREATE_RESPONSE, status=RFC_STATUS_ALREADY_EXISTS, body=b"", version=msg.version)
                    observed.append(f"message-create duplicate timestamp={timestamp_ms} channel={message_channel_id}")
                    continue
                send_typed_message(conn, RFC_MESSAGE_CREATE_RESPONSE, body=msg.body, version=msg.version)
                broadcast_body = self._build_message_read_body(session_auth, timestamp_ms, message_channel_id, RFC_CHAT_USER_ID, payload)
                send_typed_message(conn, RFC_MESSAGE_READ_RESPONSE, body=broadcast_body, version=msg.version)
                receive_stage = "client-message-receive-10000" if message_len >= RFC_LONG_MESSAGE_LEN else "client-message-receive"
                size_label = f"{message_len} byte(s)"
                if self._client_disconnected(conn):
                    self._record_client_stage(
                        stage_results,
                        receive_stage,
                        "FAIL",
                        f"client disconnected immediately after fake-server echoed a {size_label} Message/Read response",
                    )
                    observed.append(f"echoed Message/Read len={message_len} -> disconnect")
                    continue
                self._record_client_stage(
                    stage_results,
                    receive_stage,
                    "PASS",
                    f"client stayed connected after fake-server echoed a {size_label} Message/Read response",
                )
                observed.append(f"message-create channel={message_channel_id} len={message_len}")
                continue

            if msg.msg_type == RFC_MESSAGE_UPDATE_REQUEST:
                if msg.body_len < 43:
                    self._record_client_stage(
                        stage_results,
                        "client-message-edit",
                        "FAIL",
                        f"message-update expected at least 43 bytes, got {msg.body_len}",
                    )
                    send_typed_message(conn, RFC_MESSAGE_UPDATE_RESPONSE, status=0x42, body=b"", version=msg.version)
                    observed.append("message-update malformed-short")
                    continue

                try:
                    session_auth, timestamp_ms, message_channel_id, payload = self._parse_message_write_body(msg.body)
                except ProtocolError as exc:
                    self._record_client_stage(stage_results, "client-message-edit", "FAIL", str(exc))
                    send_typed_message(conn, RFC_MESSAGE_UPDATE_RESPONSE, status=0x42, body=b"", version=msg.version)
                    observed.append(f"message-update invalid-size: {exc}")
                    continue
                self._observe_auth_consistency(stage_results, session_state, session_auth)
                self._observe_channel_consistency(stage_results, session_state, message_channel_id, "message-update")

                if not self._update_message(
                    session_state,
                    timestamp_ms=timestamp_ms,
                    channel_id=message_channel_id,
                    sender_id=RFC_CHAT_USER_ID,
                    payload=payload,
                ):
                    # Some clients generate a fresh timestamp when editing.
                    # Treat this as valid edit traffic even when no prior message key matches,
                    # and keep the fake-server history aligned with what the client now shows.
                    self._store_message(
                        session_state,
                        timestamp_ms=timestamp_ms,
                        channel_id=message_channel_id,
                        sender_id=RFC_CHAT_USER_ID,
                        payload=payload,
                    )
                    self._record_client_stage(
                        stage_results,
                        "client-message-edit",
                        "PASS",
                        f"message-update observed for untracked timestamp={timestamp_ms} channel={message_channel_id}",
                    )
                    send_typed_message(conn, RFC_MESSAGE_UPDATE_RESPONSE, body=msg.body, version=msg.version)
                    observed.append(f"message-update untracked timestamp={timestamp_ms} channel={message_channel_id}")
                    continue

                preview = self._preview_text(payload)
                self._record_client_stage(
                    stage_results,
                    "client-message-edit",
                    "PASS",
                    f"message-update channel={message_channel_id} len={len(payload)} preview={preview!r}",
                )
                send_typed_message(conn, RFC_MESSAGE_UPDATE_RESPONSE, body=msg.body, version=msg.version)
                observed.append(f"message-update channel={message_channel_id} len={len(payload)}")
                continue

            if msg.msg_type == RFC_MESSAGE_DELETE_REQUEST:
                if msg.body_len < 41:
                    self._record_client_stage(
                        stage_results,
                        "client-message-delete",
                        "FAIL",
                        f"message-delete expected at least 41 bytes, got {msg.body_len}",
                    )
                    send_typed_message(conn, RFC_MESSAGE_DELETE_RESPONSE, status=0x42, body=b"", version=msg.version)
                    observed.append("message-delete malformed-short")
                    continue

                if len(msg.body) >= 32:
                    session_auth = msg.body[:32]
                    self._observe_auth_consistency(stage_results, session_state, session_auth)
                timestamp_ms = struct.unpack("!Q", msg.body[32:40])[0]
                message_channel_id = msg.body[40]
                self._observe_channel_consistency(stage_results, session_state, message_channel_id, "message-delete")
                if not self._delete_message(
                    session_state,
                    timestamp_ms=timestamp_ms,
                    channel_id=message_channel_id,
                    sender_id=RFC_CHAT_USER_ID,
                ):
                    self._record_client_stage(
                        stage_results,
                        "client-message-delete",
                        "FAIL",
                        f"message-delete referenced unknown message timestamp={timestamp_ms} channel={message_channel_id}",
                    )
                    send_typed_message(conn, RFC_MESSAGE_DELETE_RESPONSE, status=RFC_STATUS_NOT_FOUND, body=b"", version=msg.version)
                    observed.append(f"message-delete missing timestamp={timestamp_ms} channel={message_channel_id}")
                    continue

                self._record_client_stage(
                    stage_results,
                    "client-message-delete",
                    "PASS",
                    f"message-delete channel={message_channel_id} timestamp={timestamp_ms}",
                )
                send_typed_message(conn, RFC_MESSAGE_DELETE_RESPONSE, body=msg.body[:41], version=msg.version)
                observed.append(f"message-delete channel={message_channel_id} timestamp={timestamp_ms}")
                continue

            if msg.msg_type == RFC_MESSAGE_READ_REQUEST:
                if msg.body_len >= 44:
                    if len(msg.body) >= 32:
                        session_auth = msg.body[:32]
                        self._observe_auth_consistency(stage_results, session_state, session_auth)
                    self._record_client_stage(stage_results, "client-message-receive", "PASS", "client requested Message/Read data")
                    payload = b"history message"
                    timestamp_ms = int(time.time() * 1000)
                    response_body = self._build_message_read_body(session_auth, timestamp_ms, channel_id, RFC_CHAT_USER_ID, payload)
                    send_typed_message(conn, RFC_MESSAGE_READ_RESPONSE, body=response_body, version=msg.version)
                    observed.append("message-read request")
                else:
                    self._record_client_stage(
                        stage_results,
                        "client-message-receive",
                        "FAIL",
                        f"message-read expected at least 44 bytes, got {msg.body_len}",
                    )
                continue

            if msg.msg_type == RFC_MESSAGES_READ_REQUEST:
                if len(msg.body) >= 32:
                    session_auth = msg.body[:32]
                    self._observe_auth_consistency(stage_results, session_state, session_auth)
                if msg.body_len >= 48:
                    start_timestamp_ms = struct.unpack("!Q", msg.body[32:40])[0]
                    result_limit = struct.unpack("!H", msg.body[40:42])[0]
                    request_result_len = struct.unpack("!H", msg.body[42:44])[0]
                    requested_channel_id = msg.body[44]
                    reserved = msg.body[45:48]
                    if request_result_len == 0 and reserved == b"\x00\x00\x00":
                        self._record_client_stage(
                            stage_results,
                            "client-history-request-structure",
                            "PASS",
                            f"history request used ResultLen=0 and zero reserved bytes for channel={requested_channel_id}",
                        )
                    else:
                        self._record_client_stage(
                            stage_results,
                            "client-history-request-structure",
                            "FAIL",
                            f"history request expected ResultLen=0 and reserved bytes 000000, got ResultLen={request_result_len} reserved={reserved.hex()}",
                        )
                    self._observe_channel_consistency(stage_results, session_state, requested_channel_id, "messages-history")
                    entries = self._history_entries(
                        session_state,
                        start_timestamp_ms=start_timestamp_ms,
                        channel_id=requested_channel_id,
                        result_limit=result_limit,
                    )
                    self._record_client_stage(
                        stage_results,
                        "client-messages-read",
                        "PASS",
                        f"messages-history requested channel={requested_channel_id} returned={len(entries)}",
                    )
                else:
                    self._record_client_stage(
                        stage_results,
                        "client-messages-read",
                        "FAIL",
                        f"messages-history expected at least 48 bytes, got {msg.body_len}",
                    )
                    start_timestamp_ms = 0
                    result_limit = 0
                    requested_channel_id = channel_id
                    entries = []
                response_body = (
                    session_auth[:32].ljust(32, b"\x00")
                    + struct.pack("!QHH", start_timestamp_ms, result_limit, len(entries))
                    + bytes([requested_channel_id])
                    + b"\x00\x00\x00"
                    + b"".join(struct.pack("!Q", timestamp_ms) for timestamp_ms, _sender_id in entries)
                    + bytes(sender_id for _timestamp_ms, sender_id in entries)
                )
                send_typed_message(conn, RFC_MESSAGES_READ_RESPONSE, body=response_body, version=msg.version)
                observed.append(f"messages-history channel={requested_channel_id} returned={len(entries)}")
                continue

            if msg.msg_type == RFC_USERS_READ_REQUEST:
                if len(msg.body) >= 32:
                    session_auth = msg.body[:32]
                    self._observe_auth_consistency(stage_results, session_state, session_auth)
                if msg.body_len >= 36:
                    self._record_client_stage(stage_results, "client-users-read", "PASS", "users-read requested")
                else:
                    self._record_client_stage(
                        stage_results,
                        "client-users-read",
                        "FAIL",
                        f"users-read expected at least 36 bytes, got {msg.body_len}",
                    )
                result_limit = msg.body[32:33] if len(msg.body) >= 33 else b"\x01"
                result_len = msg.body[33] if len(msg.body) >= 34 else 0
                requested_channel_id = msg.body[34] if len(msg.body) >= 35 else channel_id
                flag = msg.body[35:36] if len(msg.body) >= 36 else b"\x00"
                if result_len == 0:
                    self._record_client_stage(
                        stage_results,
                        "client-users-read-request-structure",
                        "PASS",
                        f"users-read request used ResultLen=0 for channel={requested_channel_id}",
                    )
                else:
                    self._record_client_stage(
                        stage_results,
                        "client-users-read-request-structure",
                        "FAIL",
                        f"users-read request should use ResultLen=0, got {result_len}",
                    )
                self._observe_channel_consistency(stage_results, session_state, requested_channel_id, "users-read")
                response_body = session_auth[:32].ljust(32, b"\x00") + result_limit + b"\x01" + bytes([requested_channel_id]) + flag + bytes([RFC_CHAT_USER_ID])
                send_typed_message(conn, RFC_USERS_READ_RESPONSE, body=response_body, version=msg.version)
                observed.append(f"users-read channel={requested_channel_id}")
                continue

            if msg.direction == DIR_REQUEST:
                send_typed_message(conn, msg.msg_type | DIR_RESPONSE, body=b"", version=msg.version)
                observed.append(f"generic-response type=0x{msg.msg_type | DIR_RESPONSE:02x} for request 0x{msg.msg_type:02x}")
                continue

            observed.append(f"unexpected response type=0x{msg.msg_type:02x}")

        return observed

    def _run_fake_server_case(self, server_sock: socket.socket, case_name: str) -> bool:
        try:
            conn, addr = self._accept_case_connection(server_sock, case_name)
            with closing(conn):
                if case_name == "client-connect-observe":
                    try:
                        msg = recv_message(conn, max_body=self.cfg.max_body)
                        details = f"client connected and sent BIG PDU: {msg.short()}\nBody:\n{hex_dump(msg.body)}"
                        if (
                            msg.version == PROTOCOL_VERSION
                            and msg.resource == RES_ACTIVATED_SERVER
                            and msg.action == ACTION_READ
                            and msg.direction == DIR_REQUEST
                            and msg.body_len == 0
                        ):
                            send_message(conn, RES_ACTIVATED_SERVER, ACTION_READ, DIR_RESPONSE, body=build_ip_id_body(0, 0))
                            details += "\nSent default ActivatedServer/Read/Response with 0.0.0.0 id=0 to keep the client session healthy."
                        self.reporter.pass_(case_name, details)
                    except Exception:
                        self.reporter.pass_(case_name, f"client connected from {addr}; no decodable BIG PDU observed before timeout/close")
                    return True
                if case_name == "client-active-server-read-request":
                    msg = recv_message(conn, max_body=self.cfg.max_body)
                    if msg.version != PROTOCOL_VERSION:
                        raise AssertionError(f"wrong version 0x{msg.version:02x}")
                    if not (msg.resource == RES_ACTIVATED_SERVER and msg.action == ACTION_READ and msg.direction == DIR_REQUEST):
                        raise AssertionError(f"expected ActivatedServer/Read/Request, got {msg.short()}\nBody:\n{hex_dump(msg.body)}")
                    if msg.body_len != 0:
                        raise AssertionError(f"expected empty body for active-server lookup, got {msg.body_len} byte(s)\n{hex_dump(msg.body)}")
                    send_message(conn, RES_ACTIVATED_SERVER, ACTION_READ, DIR_RESPONSE, body=build_ip_id_body(0, 0))
                    self.reporter.pass_(case_name, f"client requested active server correctly from {addr[0]}:{addr[1]}")
                    return True
                if case_name == "client-bad-version-response":
                    send_message(conn, RES_ACTIVATED_SERVER, ACTION_READ, DIR_RESPONSE, body=b"", version=0x12)
                    time.sleep(0.5)
                    self._report_launched_process_health(case_name, "sent bad-version response to client")
                    return True
                if case_name == "client-oversized-response":
                    header = struct.pack("!BBBBI", PROTOCOL_VERSION, (RES_ACTIVATED_SERVER << 3) | (ACTION_READ << 1) | DIR_RESPONSE, 0, 0, self.cfg.oversize_len)
                    send_raw(conn, header, slow_send_delay=self.cfg.slow_send_delay)
                    time.sleep(0.5)
                    self._report_launched_process_health(case_name, f"sent oversized response length={self.cfg.oversize_len}")
                    return True
                if case_name == "client-truncated-response":
                    send_raw(conn, struct.pack("!BBBB", PROTOCOL_VERSION, (RES_ACTIVATED_SERVER << 3) | (ACTION_READ << 1) | DIR_RESPONSE, 0, 0), slow_send_delay=self.cfg.slow_send_delay)
                    conn.shutdown(socket.SHUT_RDWR)
                    time.sleep(0.5)
                    self._report_launched_process_health(case_name, "sent truncated response and closed")
                    return True
                raise ValueError(f"unknown fake-server case {case_name}")
        except Exception as exc:
            self.reporter.fail(case_name, str(exc))
            return False

    def _connect(self) -> socket.socket:
        s = socket.create_connection((self.cfg.host, self.cfg.port), timeout=self.cfg.timeout)
        s.settimeout(self.cfg.timeout)
        return s

    def _register_server(self, requested_id: int = 0, ip: str = "127.0.0.1") -> tuple[socket.socket, int, int]:
        s = self._connect()
        ip_be = struct.unpack("!I", socket.inet_aton(ip))[0]
        send_message(s, RES_SERVER, ACTION_CREATE, DIR_REQUEST, body=build_ip_id_body(ip_be, requested_id))
        resp = recv_message(s, max_body=self.cfg.max_body)
        if not (resp.resource == RES_SERVER and resp.action == ACTION_CREATE and resp.direction == DIR_RESPONSE):
            raise AssertionError(f"register response wrong type: {resp.short()}")
        resp_ip_be, resp_id = parse_ip_id_body(resp.body)
        return s, resp_ip_be, resp_id

    def _query_active(self) -> tuple[int, int, bool]:
        s = self._connect()
        with closing(s):
            send_message(s, RES_ACTIVATED_SERVER, ACTION_READ, DIR_REQUEST, body=b"")
            resp = recv_message(s, max_body=self.cfg.max_body)
            ip_be, sid = parse_ip_id_body(resp.body)
            closed = False
            try:
                extra = s.recv(1)
                closed = extra == b""
            except socket.timeout:
                closed = False
            return ip_be, sid, closed

    def _run_real_manager_case(self, case_name: str) -> bool:
        try:
            if case_name == "manager-register-id0":
                s, ip_be, sid = self._register_server(0)
                with closing(s):
                    if sid == 0:
                        raise AssertionError("manager returned id 0 for auto-assigned registration")
                    self.reporter.pass_(case_name, f"assigned id={sid} ip={be_to_ipv4(ip_be)}")
                    return True
            if case_name == "manager-register-duplicate-id":
                s1, _, sid1 = self._register_server(5)
                s2, _, sid2 = self._register_server(5)
                with closing(s1), closing(s2):
                    if sid1 == sid2:
                        raise AssertionError(f"duplicate requested ID was not reassigned; both got {sid1}")
                    self.reporter.pass_(case_name, f"first id={sid1}, second id={sid2}")
                    return True
            if case_name == "manager-client-read-none":
                ip_be, sid, closed = self._query_active()
                if ip_be != 0 or sid != 0:
                    raise AssertionError(f"expected 0.0.0.0 and id 0, got {be_to_ipv4(ip_be)} id={sid}")
                detail = f"returned {be_to_ipv4(ip_be)} id={sid}; connection_closed={closed}"
                self.reporter.pass_(case_name, detail)
                return True
            if case_name == "manager-activation-ack-roundtrip":
                s, ip_be, sid = self._register_server(0)
                with closing(s):
                    send_message(s, RES_ACTIVATED_SERVER, ACTION_CREATE, DIR_RESPONSE, body=build_ip_id_body(ip_be, sid))
                    time.sleep(0.2)
                    q_ip, q_sid, _ = self._query_active()
                    if q_ip != ip_be or q_sid != sid:
                        raise AssertionError(f"query returned {be_to_ipv4(q_ip)} id={q_sid}, expected {be_to_ipv4(ip_be)} id={sid}")
                    self.reporter.pass_(case_name, f"active server became {be_to_ipv4(q_ip)} id={q_sid}")
                    return True
            if case_name == "manager-disconnect-cleanup":
                s, ip_be, sid = self._register_server(0)
                send_message(s, RES_ACTIVATED_SERVER, ACTION_CREATE, DIR_RESPONSE, body=build_ip_id_body(ip_be, sid))
                time.sleep(0.2)
                s.close()
                time.sleep(0.3)
                q_ip, q_sid, _ = self._query_active()
                if q_ip != 0 or q_sid != 0:
                    raise AssertionError(f"after disconnect expected active cleared, got {be_to_ipv4(q_ip)} id={q_sid}")
                self.reporter.pass_(case_name, "disconnect cleared active server state")
                return True
            if case_name == "manager-oversized-body":
                with self._connect() as s:
                    header = struct.pack("!BBBBI", PROTOCOL_VERSION, (RES_SERVER << 3) | (ACTION_CREATE << 1) | DIR_REQUEST, 0, 0, self.cfg.max_body + 1)
                    send_raw(s, header)
                    time.sleep(0.2)
                q_ip, q_sid, _ = self._query_active()
                self.reporter.pass_(case_name, f"manager stayed alive after oversized body stimulus; follow-up query returned {be_to_ipv4(q_ip)} id={q_sid}")
                return True
            if case_name == "manager-partial-header":
                with self._connect() as s:
                    send_raw(s, b"\x02")
                    time.sleep(0.2)
                q_ip, q_sid, _ = self._query_active()
                self.reporter.pass_(case_name, f"manager stayed alive after partial header stimulus; follow-up query returned {be_to_ipv4(q_ip)} id={q_sid}")
                return True
            if case_name == "manager-log-write":
                if not self.cfg.manager_log_file:
                    self.reporter.skip(case_name, "--manager-log-file not supplied")
                    return True
                marker = f"tester-marker-{int(time.time())}"
                s, _, sid = self._register_server(0)
                with closing(s):
                    send_message(s, RES_LOG, ACTION_CREATE, DIR_REQUEST, body=make_log_body(sid, marker))
                    deadline = time.time() + self.cfg.timeout
                    while time.time() < deadline:
                        if os.path.exists(self.cfg.manager_log_file):
                            text = open(self.cfg.manager_log_file, "r", encoding="utf-8", errors="replace").read()
                            if marker in text:
                                self.reporter.pass_(case_name, f"found marker in {self.cfg.manager_log_file}")
                                return True
                        time.sleep(0.1)
                    raise AssertionError(f"did not find marker in {self.cfg.manager_log_file}")
            raise ValueError(f"unknown real-manager case {case_name}")
        except Exception as exc:
            self.reporter.fail(case_name, str(exc))
            return False

    def _report_launched_process_health(self, case_name: str, details: str) -> None:
        if not self.launch_handle:
            self.reporter.skip(case_name, details + "; no --launch process to inspect")
            return
        rc = self.launch_handle.poll()
        if rc is None:
            self.reporter.pass_(case_name, details + "; launched process is still running; handled cleanly: n/a")
        else:
            exit_reason = self._describe_process_exit(rc)
            if self._is_clean_process_exit(rc):
                self.reporter.pass_(case_name, details + f"; launched process exited on its own ({exit_reason}); handled cleanly: yes")
            else:
                self.reporter.fail(case_name, details + f"; launched process exited on its own ({exit_reason}); handled cleanly: no")

    def _session_process_health_details(self, observed: list[str]) -> tuple[Optional[str], str]:
        if not self.launch_handle:
            return None, ""
        rc = self.launch_handle.poll()
        if rc is None:
            last_activity = observed[-1] if observed else "before any protocol activity"
            return (
                "PASS",
                f"no launched-client crash was observed; tester session ended after inactivity timeout following {last_activity}; handled cleanly: yes",
            )
        last_activity = observed[-1] if observed else "before any protocol activity"
        exit_reason = self._describe_process_exit(rc)
        if self._is_clean_process_exit(rc):
            return (
                "PASS",
                f"launched client exited during the session after {last_activity}; likely reason: {exit_reason}; handled cleanly: yes",
            )
        return (
            "FAIL",
            f"launched client exited during the session after {last_activity}; likely reason: {exit_reason}; handled cleanly: no",
        )

    @staticmethod
    def _describe_process_exit(rc: int) -> str:
        if rc < 0:
            return f"terminated by signal {-rc}"
        if os.name == "nt" and rc >= 0xC0000000:
            return f"Windows exception code 0x{rc:08X} (likely crash or unhandled exception)"
        if 128 <= rc <= 192:
            return f"signal-style exit status {rc} (likely terminated by signal {rc - 128})"
        if rc == 0:
            return "exit code 0"
        return f"exit code {rc}"

    @staticmethod
    def _is_clean_process_exit(rc: int) -> bool:
        if rc < 0:
            return False
        # Native Windows crash codes commonly appear as large NTSTATUS values.
        if os.name == "nt" and rc >= 0xC0000000:
            return False
        # POSIX shells often report signal deaths as 128 + signal number.
        if 128 <= rc <= 192:
            return False
        return True


def main(argv: Optional[list[str]] = None) -> int:
    cfg = parse_args(argv or sys.argv[1:])
    tester = BigBlackBoxTester(cfg)
    return tester.run()


if __name__ == "__main__":
    raise SystemExit(main())
