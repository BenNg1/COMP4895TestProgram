from __future__ import annotations

import json
import socket
import time
from typing import Any

from .proto import (
    DIR_REQUEST,
    DIR_RESPONSE,
    MAX_BODY_LEN,
    ProtocolError,
    hex_dump,
    recv_message,
    send_message,
    send_raw,
)
from .reporter import Reporter


class ScenarioRunner:
    def __init__(self, sock: socket.socket, reporter: Reporter, timeout: float, max_body: int, slow_send_delay: float):
        self.sock = sock
        self.reporter = reporter
        self.timeout = timeout
        self.max_body = max_body
        self.slow_send_delay = slow_send_delay
        self.step_notes: list[str] = []

    def run(self, scenario_path: str) -> None:
        with open(scenario_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        for case in data.get("cases", []):
            name = case.get("name", "unnamed-scenario-case")
            try:
                self.step_notes = []
                self._run_case(case)
                details = case.get("description", "scenario completed")
                if self.step_notes:
                    details += "\n" + "\n".join(self.step_notes)
                self.reporter.pass_(name, details)
            except Exception as exc:
                self.reporter.fail(name, f"scenario failed: {exc}")
                if not data.get("keep_going", False):
                    break

    def _run_case(self, case: dict[str, Any]) -> None:
        self.sock.settimeout(self.timeout)
        for step in case.get("steps", []):
            action = step.get("action")
            if action == "expect_message":
                msg = recv_message(self.sock, max_body=self.max_body)
                for k in ("version", "resource", "action_code", "direction", "status", "body_len"):
                    if k in step:
                        expected = step[k]
                        actual = {
                            "version": msg.version,
                            "resource": msg.resource,
                            "action_code": msg.action,
                            "direction": msg.direction,
                            "status": msg.status,
                            "body_len": msg.body_len,
                        }[k]
                        if actual != expected:
                            raise AssertionError(f"expected {k}={expected}, got {actual}; body=\n{hex_dump(msg.body)}")
                if "body_hex" in step:
                    expected_body = bytes.fromhex(step["body_hex"])
                    if msg.body != expected_body:
                        raise AssertionError(
                            f"expected body_hex={step['body_hex']}, got\n{hex_dump(msg.body)}"
                        )
                if "body_utf8" in step:
                    actual_text = msg.body.decode("utf-8", errors="replace")
                    if actual_text != step["body_utf8"]:
                        raise AssertionError(f"expected body_utf8={step['body_utf8']!r}, got {actual_text!r}")
                self.step_notes.append(f"observed {msg.short()}\n{hex_dump(msg.body)}")
            elif action == "send_message":
                send_message(
                    self.sock,
                    resource=step["resource"],
                    action=step["action_code"],
                    direction=step["direction"],
                    status=step.get("status", 0),
                    body=bytes.fromhex(step.get("body_hex", "")),
                    version=step.get("version", 0x02),
                    padding=step.get("padding", 0),
                )
                self.step_notes.append(
                    f"sent version=0x{step.get('version', 0x02):02x} resource={step['resource']} "
                    f"action={step['action_code']} direction={step['direction']} "
                    f"body={step.get('body_hex', '') or '<empty>'}"
                )
            elif action == "send_raw_hex":
                send_raw(self.sock, bytes.fromhex(step["hex"]), slow_send_delay=self.slow_send_delay)
                self.step_notes.append(f"sent raw {step['hex']}")
            elif action == "sleep":
                time.sleep(float(step.get("seconds", 0)))
                self.step_notes.append(f"slept {float(step.get('seconds', 0))} second(s)")
            elif action == "close":
                self.sock.close()
                self.step_notes.append("closed socket")
                return
            else:
                raise ValueError(f"unknown scenario step action: {action}")
