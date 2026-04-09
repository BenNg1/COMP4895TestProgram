from __future__ import annotations

import ipaddress
import socket
import struct
from dataclasses import dataclass
from typing import Optional

PROTOCOL_VERSION_MAJOR = 0
PROTOCOL_VERSION_MINOR = 2
PROTOCOL_VERSION = ((PROTOCOL_VERSION_MAJOR & 0x0F) << 4) | (PROTOCOL_VERSION_MINOR & 0x0F)

RES_SERVER = 0
RES_ACTIVATED_SERVER = 1
RES_LOG = 3

ACTION_CREATE = 0
ACTION_READ = 1
ACTION_UPDATE = 2
ACTION_DELETE = 3

DIR_REQUEST = 0
DIR_RESPONSE = 1

STATUS_OK = 0
BODY_IP_ID_LEN = 5
GLOBAL_HDR_WIRE_SIZE = 8
MAX_BODY_LEN = 1024 * 1024


def msg_type_make(resource: int, action: int, direction: int) -> int:
    return ((resource & 0x1F) << 3) | ((action & 0x03) << 1) | (direction & 0x01)


def msg_resource(msg_type: int) -> int:
    return (msg_type >> 3) & 0x1F


def msg_action(msg_type: int) -> int:
    return (msg_type >> 1) & 0x03


def msg_direction(msg_type: int) -> int:
    return msg_type & 0x01


@dataclass
class Message:
    version: int
    msg_type: int
    status: int
    padding: int
    body_len: int
    body: bytes = b""

    @property
    def resource(self) -> int:
        return msg_resource(self.msg_type)

    @property
    def action(self) -> int:
        return msg_action(self.msg_type)

    @property
    def direction(self) -> int:
        return msg_direction(self.msg_type)

    def short(self) -> str:
        return (
            f"ver=0x{self.version:02x} res={self.resource} act={self.action} "
            f"dir={self.direction} status={self.status} body_len={self.body_len}"
        )


class ProtocolError(Exception):
    pass


def recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks = []
    remaining = n
    while remaining > 0:
        data = sock.recv(remaining)
        if not data:
            raise EOFError(f"socket closed while waiting for {remaining} more byte(s)")
        chunks.append(data)
        remaining -= len(data)
    return b"".join(chunks)


def recv_message(sock: socket.socket, max_body: int = MAX_BODY_LEN) -> Message:
    header = recv_exact(sock, GLOBAL_HDR_WIRE_SIZE)
    version, msg_type, status, padding, body_len = struct.unpack("!BBBBI", header)
    if body_len > max_body:
        raise ProtocolError(f"body_len={body_len} exceeds max_body={max_body}")
    body = recv_exact(sock, body_len) if body_len else b""
    return Message(version, msg_type, status, padding, body_len, body)


def send_message(
    sock: socket.socket,
    resource: int,
    action: int,
    direction: int,
    status: int = STATUS_OK,
    body: bytes = b"",
    *,
    version: int = PROTOCOL_VERSION,
    padding: int = 0,
) -> None:
    header = struct.pack("!BBBBI", version, msg_type_make(resource, action, direction), status, padding, len(body))
    sock.sendall(header + body)


def send_typed_message(
    sock: socket.socket,
    msg_type: int,
    status: int = STATUS_OK,
    body: bytes = b"",
    *,
    version: int = PROTOCOL_VERSION,
    padding: int = 0,
) -> None:
    header = struct.pack("!BBBBI", version, msg_type, status, padding, len(body))
    sock.sendall(header + body)


def send_raw(sock: socket.socket, data: bytes, *, slow_send_delay: float = 0.0) -> None:
    if slow_send_delay <= 0:
        sock.sendall(data)
        return
    for b in data:
        sock.sendall(bytes([b]))
        if slow_send_delay > 0:
            import time

            time.sleep(slow_send_delay)


def build_ip_id_body(ip_be: int, server_id: int) -> bytes:
    return struct.pack("!IB", ip_be, server_id)


def parse_ip_id_body(body: bytes) -> tuple[int, int]:
    if len(body) != BODY_IP_ID_LEN:
        raise ProtocolError(f"expected {BODY_IP_ID_LEN}-byte IP+ID body, got {len(body)}")
    return struct.unpack("!IB", body)


def ipv4_to_be(ip_str: str) -> int:
    return struct.unpack("!I", ipaddress.IPv4Address(ip_str).packed)[0]


def be_to_ipv4(ip_be: int) -> str:
    return str(ipaddress.IPv4Address(struct.pack("!I", ip_be)))


def peer_ip_be(sock: socket.socket, fallback: str = "127.0.0.1") -> int:
    try:
        host, _ = sock.getsockname()
        return ipv4_to_be(host)
    except OSError:
        return ipv4_to_be(fallback)


def hex_dump(data: bytes, width: int = 16) -> str:
    if not data:
        return "<empty>"
    lines = []
    for i in range(0, len(data), width):
        chunk = data[i : i + width]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{i:04x}  {hex_part:<{width*3}}  {ascii_part}")
    return "\n".join(lines)


def make_log_body(server_id: int, text: str) -> bytes:
    encoded = text.encode("utf-8", errors="replace")
    return struct.pack("!BBH", 0, server_id & 0xFF, len(encoded)) + encoded
