from __future__ import annotations

import argparse
import os
import socket
import struct
import sys
import time
from contextlib import closing
from dataclasses import dataclass
from typing import Optional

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
    p.add_argument("--keep-going", action="store_true")
    p.add_argument("--max-body", type=int, default=MAX_BODY_LEN)
    p.add_argument("--oversize-len", type=int, default=1_000_000)
    p.add_argument("--slow-send-delay", type=float, default=0.0)
    p.add_argument("--fuzz-count", type=int, default=25)
    p.add_argument("--manager-log-file", help="Optional manager log path for log-write test")
    p.add_argument("--scenario", help="JSON scenario file for fake-server or fake-manager scripted cases")
    ns = p.parse_args(argv)
    return Config(**vars(ns))


class BigBlackBoxTester:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.reporter = Reporter(verbose=cfg.verbose)
        self.launch_handle: Optional[LaunchHandle] = None

    def run(self) -> int:
        try:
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
                if self.cfg.suite in {"basic", "all"}:
                    cases.extend(["client-active-server-read-request"])
                    if self.cfg.suite == "all":
                        cases.extend(["client-connect-observe"])
                if self.cfg.suite in {"abuse", "all"}:
                    cases.extend(["client-bad-version-response", "client-oversized-response", "client-truncated-response"])
            for case_name in cases:
                ok = self._run_fake_case_with_optional_launch(server_sock, case_name, self._run_fake_server_case)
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
                self.launch_handle = launch_command(self.cfg.launch, cwd=self.cfg.cwd)
                time.sleep(0.2)
            return runner(server_sock, case_name)
        except LaunchError as exc:
            self.reporter.fail(case_name, str(exc))
            return False
        finally:
            if self.launch_handle:
                self.launch_handle.terminate()
                self.launch_handle = None

    def _run_fake_scenario_with_optional_launch(self, server_sock: socket.socket, case_name: str) -> None:
        try:
            if self.cfg.launch:
                self.launch_handle = launch_command(self.cfg.launch, cwd=self.cfg.cwd)
                time.sleep(0.2)
            conn, _ = self._accept_case_connection(server_sock, case_name)
            with closing(conn):
                ScenarioRunner(conn, self.reporter, self.cfg.timeout, self.cfg.max_body, self.cfg.slow_send_delay).run(self.cfg.scenario)
        except LaunchError as exc:
            self.reporter.fail(case_name, str(exc))
        except Exception as exc:
            self.reporter.fail(case_name, str(exc))
        finally:
            if self.launch_handle:
                self.launch_handle.terminate()
                self.launch_handle = None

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
            if case_name != "client-chat-session":
                raise ValueError(f"unknown fake-manager client case {case_name}")

            observed: list[str] = []
            deadline = time.time() + self.cfg.timeout
            while time.time() < deadline:
                remaining = max(0.05, deadline - time.time())
                server_sock.settimeout(remaining)
                try:
                    conn, addr = server_sock.accept()
                except socket.timeout:
                    break
                with closing(conn):
                    conn.settimeout(self.cfg.timeout)
                    observed.extend(self._handle_client_chat_connection(conn, addr))

            if not observed:
                raise AssertionError(f"timed out waiting for a manager-speaking client on {self.cfg.host}:{self.cfg.port}")
            if not any(item.startswith("discovery") for item in observed):
                raise AssertionError(f"client connected but did not send a discovery request; observed: {', '.join(observed)}")

            details = "Observed stages:\n" + "\n".join(f"- {item}" for item in observed)
            self.reporter.pass_(case_name, details)
            return True
        except Exception as exc:
            self.reporter.fail(case_name, str(exc))
            return False

    def _handle_client_chat_connection(self, conn: socket.socket, addr: tuple[str, int]) -> list[str]:
        observed: list[str] = []
        discovery_ip_be = peer_ip_be(conn, fallback=self.cfg.host if self.cfg.host != "0.0.0.0" else "127.0.0.1")

        while True:
            try:
                msg = recv_message(conn, max_body=self.cfg.max_body)
            except EOFError:
                break
            except socket.timeout:
                break

            if msg.version != PROTOCOL_VERSION:
                raise AssertionError(f"client sent unsupported version 0x{msg.version:02x} from {addr[0]}:{addr[1]}")

            if msg.msg_type == 0x0A:
                if msg.body_len not in {0, BODY_IP_ID_LEN}:
                    raise AssertionError(f"expected discovery request body_len 0 or 5, got {msg.body_len}")
                send_message(conn, RES_ACTIVATED_SERVER, ACTION_READ, DIR_RESPONSE, body=build_ip_id_body(discovery_ip_be, 1), version=msg.version)
                observed.append(f"discovery from {addr[0]}:{addr[1]} -> {be_to_ipv4(discovery_ip_be)} id=1")
                continue

            if msg.msg_type == 0x10:
                if msg.body_len != 0x21:
                    raise AssertionError(f"expected account-create body_len 33, got {msg.body_len}")
                send_typed_message(conn, 0x11, body=b"", version=msg.version)
                username = msg.body[:16].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                observed.append(f"account-create username={username!r}")
                continue

            if msg.msg_type == 0x14:
                if msg.body_len != 0x25:
                    raise AssertionError(f"expected login/logout body_len 37, got {msg.body_len}")
                send_typed_message(conn, 0x15, body=b"", version=msg.version)
                username = msg.body[:16].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                action = "login" if msg.body[32] else "logout"
                observed.append(f"{action} username={username!r}")
                continue

            if msg.msg_type == 0x2A:
                if msg.body_len != 0x21:
                    raise AssertionError(f"expected channel-list body_len 33, got {msg.body_len}")
                # Empty channel list: 32 auth bytes + count byte 0.
                send_typed_message(conn, 0x2B, body=bytes(0x21), version=msg.version)
                observed.append("channel-list -> 0 channels")
                continue

            if msg.msg_type == 0x22:
                if msg.body_len != 0x32:
                    raise AssertionError(f"expected channel-join body_len 50, got {msg.body_len}")
                send_typed_message(conn, 0x23, body=b"", version=msg.version)
                channel_id = msg.body[48]
                observed.append(f"channel-join id={channel_id}")
                continue

            send_typed_message(conn, msg.msg_type | 0x01, body=b"", version=msg.version)
            observed.append(f"generic-response type=0x{msg.msg_type | 0x01:02x} for request 0x{msg.msg_type:02x}")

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
            self.reporter.pass_(case_name, details + "; launched process is still running")
        else:
            self.reporter.fail(case_name, details + f"; launched process exited rc={rc}")


def main(argv: Optional[list[str]] = None) -> int:
    cfg = parse_args(argv or sys.argv[1:])
    tester = BigBlackBoxTester(cfg)
    return tester.run()


if __name__ == "__main__":
    raise SystemExit(main())
