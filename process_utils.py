from __future__ import annotations

import os
import shlex
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Optional


@dataclass
class LaunchHandle:
    process: subprocess.Popen
    command: str

    def poll(self) -> Optional[int]:
        return self.process.poll()

    def is_running(self) -> bool:
        return self.process.poll() is None

    def terminate(self) -> None:
        if self.is_running():
            self.process.terminate()
            try:
                self.process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=2)


def launch_command(command: str, cwd: Optional[str] = None) -> LaunchHandle:
    if os.name == "nt":
        proc = subprocess.Popen(command, cwd=cwd, shell=True)
    else:
        proc = subprocess.Popen(shlex.split(command), cwd=cwd)
    return LaunchHandle(process=proc, command=command)


def wait_for_connectable(host: str, port: int, timeout: float = 3.0) -> bool:
    import socket

    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.3):
                return True
        except OSError:
            time.sleep(0.05)
    return False
