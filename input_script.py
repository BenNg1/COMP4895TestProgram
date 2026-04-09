from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional


class InputScriptError(RuntimeError):
    pass


@dataclass
class InputStep:
    kind: str
    delay: float = 0.0
    data: bytes = b""


def load_input_script(path: str) -> list[InputStep]:
    script_path = Path(path)
    if not script_path.exists():
        raise InputScriptError(f"input script not found: {script_path}")
    if script_path.suffix.lower() == ".json":
        with script_path.open("r", encoding="utf-8") as f:
            payload = json.load(f)
        return _parse_json_steps(payload, script_path)
    return _parse_text_steps(script_path)


def _parse_json_steps(payload: Any, script_path: Path) -> list[InputStep]:
    if isinstance(payload, dict):
        raw_steps = payload.get("steps")
    else:
        raw_steps = payload
    if not isinstance(raw_steps, list):
        raise InputScriptError(f"{script_path} must contain a JSON array or an object with a 'steps' array")

    steps: list[InputStep] = []
    for idx, raw_step in enumerate(raw_steps, start=1):
        if isinstance(raw_step, str):
            steps.append(InputStep(kind="send", data=raw_step.encode("utf-8") + b"\n"))
            continue
        if not isinstance(raw_step, dict):
            raise InputScriptError(f"{script_path} step {idx} must be a string or object")

        if "sleep" in raw_step or "delay" in raw_step:
            value = raw_step.get("sleep", raw_step.get("delay"))
            try:
                delay = float(value)
            except (TypeError, ValueError) as exc:
                raise InputScriptError(f"{script_path} step {idx} has invalid sleep value {value!r}") from exc
            steps.append(InputStep(kind="sleep", delay=max(0.0, delay)))
            continue

        text = raw_step.get("text", raw_step.get("send"))
        hex_bytes = raw_step.get("hex")
        if text is None and hex_bytes is None:
            raise InputScriptError(f"{script_path} step {idx} must define 'text', 'send', 'hex', 'sleep', or 'delay'")

        delay_before = raw_step.get("delay_before", raw_step.get("sleep_before", 0.0))
        try:
            delay_before = float(delay_before)
        except (TypeError, ValueError) as exc:
            raise InputScriptError(f"{script_path} step {idx} has invalid delay_before value {delay_before!r}") from exc
        if delay_before > 0:
            steps.append(InputStep(kind="sleep", delay=delay_before))

        if hex_bytes is not None:
            try:
                data = bytes.fromhex(str(hex_bytes))
            except ValueError as exc:
                raise InputScriptError(f"{script_path} step {idx} has invalid hex payload {hex_bytes!r}") from exc
        else:
            if not isinstance(text, str):
                raise InputScriptError(f"{script_path} step {idx} text payload must be a string")
            repeat = raw_step.get("repeat", raw_step.get("count", 1))
            try:
                repeat = int(repeat)
            except (TypeError, ValueError) as exc:
                raise InputScriptError(f"{script_path} step {idx} has invalid repeat/count value {repeat!r}") from exc
            if repeat < 0:
                raise InputScriptError(f"{script_path} step {idx} repeat/count must be non-negative")
            text_payload = text * repeat
            suffix = raw_step.get("suffix")
            if suffix is not None:
                if not isinstance(suffix, str):
                    raise InputScriptError(f"{script_path} step {idx} suffix must be a string")
                text_payload += suffix
            elif raw_step.get("newline", True):
                text_payload += "\n"
            data = text_payload.encode("utf-8")

        steps.append(InputStep(kind="send", data=data))

        delay_after = raw_step.get("delay_after", raw_step.get("sleep_after", 0.0))
        try:
            delay_after = float(delay_after)
        except (TypeError, ValueError) as exc:
            raise InputScriptError(f"{script_path} step {idx} has invalid delay_after value {delay_after!r}") from exc
        if delay_after > 0:
            steps.append(InputStep(kind="sleep", delay=delay_after))

    return steps


def _parse_text_steps(script_path: Path) -> list[InputStep]:
    steps: list[InputStep] = []
    with script_path.open("r", encoding="utf-8") as f:
        for line in f:
            steps.append(InputStep(kind="send", data=line.encode("utf-8")))
    return steps


class InputScriptRunner:
    def __init__(self, handle, script_path: str):
        self.handle = handle
        self.script_path = script_path
        self.steps = load_input_script(script_path)
        self.stop_event = threading.Event()
        self.thread: Optional[threading.Thread] = None
        self.error: Optional[Exception] = None

    def start(self) -> None:
        if self.thread is not None:
            return
        self.thread = threading.Thread(target=self._run, name="input-script-runner", daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.stop_event.set()

    def join(self, timeout: Optional[float] = None) -> None:
        if self.thread is None:
            return
        self.thread.join(timeout=timeout)

    def _run(self) -> None:
        try:
            stdin = self.handle.process.stdin
            if stdin is None:
                raise InputScriptError("launched process has no stdin pipe for input-script replay")
            for step in self.steps:
                if self.stop_event.is_set():
                    return
                if step.kind == "sleep":
                    self._sleep(step.delay)
                    continue
                if self.handle.poll() is not None:
                    return
                try:
                    stdin.write(step.data)
                    stdin.flush()
                except (BrokenPipeError, ValueError):
                    return
        except Exception as exc:
            self.error = exc

    def _sleep(self, delay: float) -> None:
        deadline = time.time() + max(0.0, delay)
        while time.time() < deadline:
            if self.stop_event.wait(timeout=min(0.1, deadline - time.time())):
                return
