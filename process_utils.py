from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from typing import Optional


class LaunchError(RuntimeError):
    pass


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


def _split_command(command: str) -> list[str]:
    if os.name == "nt":
        try:
            return shlex.split(command, posix=False)
        except ValueError:
            return shlex.split(command)
    return shlex.split(command)


def _resolve_executable(argv: list[str], cwd: Optional[str]) -> Optional[Path]:
    if not argv:
        return None
    candidate = os.path.expandvars(os.path.expanduser(argv[0]))
    if os.path.isabs(candidate):
        path = Path(candidate)
        return path if path.exists() else None
    if cwd:
        path = Path(cwd) / candidate
        if path.exists():
            return path
    which = shutil.which(candidate)
    return Path(which) if which else None


def _is_elf_binary(path: Path) -> bool:
    try:
        with path.open("rb") as f:
            return f.read(4) == b"\x7fELF"
    except OSError:
        return False


def _windows_to_wsl_path(path: str) -> str:
    win_path = PureWindowsPath(path)
    drive = win_path.drive.rstrip(":").lower()
    tail = win_path.as_posix().split(":", 1)[-1].lstrip("/")
    return f"/mnt/{drive}/{tail}" if drive else win_path.as_posix()


def _maybe_wrap_wsl(argv: list[str], cwd: Optional[str], *, tty: bool = False) -> tuple[list[str], str]:
    resolved = _resolve_executable(argv, cwd)
    if os.name != "nt" or not resolved or not _is_elf_binary(resolved):
        return argv, argv[0]
    if not shutil.which("wsl.exe"):
        raise LaunchError(
            f"{resolved} is a Linux ELF binary. Launch it from WSL or pass an explicit wsl.exe command."
        )
    linux_argv = [_windows_to_wsl_path(str(resolved))] + argv[1:]
    wrapped = ["wsl.exe"]
    if cwd:
        wrapped.extend(["--cd", _windows_to_wsl_path(cwd)])
    if tty:
        linux_cmd = " ".join(shlex.quote(arg) for arg in linux_argv)
        bash_script = (
            "if command -v script >/dev/null 2>&1; then "
            f"exec script -qfec {shlex.quote(linux_cmd)} /dev/null; "
            f"else exec {linux_cmd}; fi"
        )
        wrapped.extend(["--", "bash", "-lc", bash_script])
    else:
        wrapped.append("--")
        wrapped.extend(linux_argv)
    return wrapped, str(resolved)


def launch_command(command: str, cwd: Optional[str] = None, *, stdin_pipe: bool = False) -> LaunchHandle:
    argv = _split_command(command)
    if not argv:
        raise LaunchError("launch command is empty")
    argv, display_command = _maybe_wrap_wsl(argv, cwd, tty=stdin_pipe)
    try:
        proc = subprocess.Popen(argv, cwd=cwd, stdin=subprocess.PIPE if stdin_pipe else None)
    except OSError as exc:
        raise LaunchError(f"failed to launch {display_command}: {exc}") from exc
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
