"""
common.py - Shared protocol, authentication and streaming helpers.

Wire protocol (over TCP, optionally wrapped in TLS)
---------------------------------------------------
Every control message is:   [4-byte big-endian length][UTF-8 JSON object]
File contents are sent as raw bytes immediately after the control message
that announces their size, so the large files never have to fit in memory
(they move in CHUNK_SIZE pieces).

Authentication never sends the password.  The client derives a key with
PBKDF2-HMAC-SHA256 (using the per-user salt sent by the server) and answers
a fresh random challenge with HMAC-SHA256(key, nonce | username).
"""

import hashlib
import hmac
import os
import socket
import struct
import sys
import time

DEFAULT_PORT = 5050
CHUNK_SIZE = 1024 * 1024            # 1 MiB streaming chunk
MB = 1024 * 1024                    # "MB" used for all rate calculations (MiB)
MAX_HEADER = 1024 * 1024            # refuse absurd control messages
PBKDF2_ITERATIONS = 200_000

_LEN = struct.Struct(">I")

CATEGORY_EXTS = {
    "text": {".txt", ".md", ".csv", ".log", ".json", ".xml", ".py"},
    "audio": {".wav", ".mp3", ".flac", ".aac", ".ogg", ".m4a"},
    "video": {".mp4", ".mkv", ".avi", ".mov", ".webm"},
}
CATEGORY_PREFIX = {"text": "T", "audio": "A", "video": "V", "other": "O"}


class ProtocolError(Exception):
    """The peer sent something that is not valid protocol."""


class ConnectionClosed(ConnectionError):
    """The peer closed the socket (possibly mid-transfer)."""


class TransferAborted(Exception):
    """Raised on purpose to simulate a dropped connection (bonus demo)."""

def send_msg(sock, obj):
    """Send one JSON control message."""
    import json
    data = json.dumps(obj).encode("utf-8")
    sock.sendall(_LEN.pack(len(data)) + data)


def recv_exact(sock, n):
    """Receive exactly n bytes or raise ConnectionClosed."""
    buf = bytearray(n)
    view = memoryview(buf)
    got = 0
    while got < n:
        r = sock.recv_into(view[got:], n - got)
        if r == 0:
            raise ConnectionClosed("peer closed the connection")
        got += r
    return bytes(buf)


def recv_msg(sock):
    """Receive one JSON control message."""
    import json
    (length,) = _LEN.unpack(recv_exact(sock, _LEN.size))
    if length > MAX_HEADER:
        raise ProtocolError("control message too large")
    try:
        obj = json.loads(recv_exact(sock, length).decode("utf-8"))
    except ValueError as exc:
        raise ProtocolError("malformed control message") from exc
    if not isinstance(obj, dict):
        raise ProtocolError("control message must be a JSON object")
    return obj


def send_file_stream(sock, fileobj, nbytes, progress=None, hasher=None):
    """Send nbytes from fileobj in chunks."""
    remaining = nbytes
    while remaining > 0:
        chunk = fileobj.read(min(CHUNK_SIZE, remaining))
        if not chunk:
            raise IOError("file ended early / changed during transfer")
        sock.sendall(chunk)
        if hasher is not None:
            hasher.update(chunk)
        if progress is not None:
            progress.update(len(chunk))
        remaining -= len(chunk)


def recv_file_stream(sock, fileobj, nbytes, progress=None, hasher=None,
                     abort_after=None):
    """
    Receive nbytes into fileobj in chunks.  If abort_after is given, raise
    TransferAborted once that many bytes arrived (used to simulate a drop).
    """
    buf = bytearray(CHUNK_SIZE)
    view = memoryview(buf)
    remaining = nbytes
    got = 0
    while remaining > 0:
        want = min(CHUNK_SIZE, remaining)
        if abort_after is not None:
            if got >= abort_after:
                raise TransferAborted()
            want = min(want, abort_after - got)
        n = sock.recv_into(view, want)
        if n == 0:
            raise ConnectionClosed("peer closed the connection mid-transfer")
        fileobj.write(view[:n])
        if hasher is not None:
            hasher.update(view[:n])
        if progress is not None:
            progress.update(n)
        remaining -= n
        got += n
    if abort_after is not None and got >= abort_after and remaining > 0:
        raise TransferAborted()


def tune_socket(sock):
    """Bigger buffers help throughput on large transfers."""
    for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
        try:
            sock.setsockopt(socket.SOL_SOCKET, opt, 4 * MB)
        except OSError:
            pass

def derive_key(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt,
                               PBKDF2_ITERATIONS)


def auth_proof(key, nonce, username):
    """HMAC proof that the holder knows the key, bound to this challenge."""
    return hmac.new(key, nonce + b"|" + username.encode("utf-8"),
                    hashlib.sha256).hexdigest()

def file_category(name):
    ext = os.path.splitext(name)[1].lower()
    for cat, exts in CATEGORY_EXTS.items():
        if ext in exts:
            return cat
    return "other"


def sha256_file(path, progress=None):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            h.update(chunk)
            if progress is not None:
                progress.update(len(chunk))
    return h.hexdigest()


def human_size(n):
    n = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


class Progress:
    """Single-line progress bar with live MB/s."""

    def __init__(self, label, total, start=0, enabled=True):
        self.label, self.total = label, total
        self.done = self.start_done = start
        self.enabled = enabled
        self.t0 = time.perf_counter()
        self.last = 0.0

    def update(self, n):
        self.done += n
        if not self.enabled:
            return
        now = time.perf_counter()
        if now - self.last < 0.25 and self.done < self.total:
            return
        self.last = now
        rate = (self.done - self.start_done) / MB / max(now - self.t0, 1e-9)
        pct = 100.0 * self.done / self.total if self.total else 100.0
        sys.stdout.write(f"\r  {self.label}: {pct:5.1f}%  "
                         f"{self.done / MB:9.1f}/{self.total / MB:.1f} MB  "
                         f"{rate:7.1f} MB/s   ")
        sys.stdout.flush()

    def finish(self):
        if self.enabled:
            print()
