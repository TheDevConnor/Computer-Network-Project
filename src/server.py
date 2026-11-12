#!/usr/bin/env python3
"""
server.py - Multithreaded socket file-sharing server (no FTP).

* One thread per client connection (ClientHandler).
* Challenge-response authentication (password never sent), with roles:
  'admin' may delete any file, 'user' only files they uploaded.
* Files are stored under logical names that show the type and are unique,
  e.g. TS001.txt (Text-Server #1), AS001.wav, VS001.mp4, OS001.bin.  The
  original name is kept in an index so clients can use either name.
* A FileLocks registry stops a file being deleted/overwritten while it is
  being uploaded or downloaded ("currently being processed").
* The StatsCollector (analysis.py) starts together with the server.

Run:
    python server.py                       # port 5050, ./server_storage
    python server.py --add-user carol      # add/replace a user
    python server.py --certfile cert.pem --keyfile key.pem   # optional TLS
"""

import argparse
import getpass
import hashlib
import hmac
import json
import os
import posixpath
import secrets
import socket
import ssl
import sys
import threading
import time
import traceback

from analysis import StatsCollector, text_summary
from common import (DEFAULT_PORT, PBKDF2_ITERATIONS, ConnectionClosed,
                    ProtocolError, auth_proof, derive_key, file_category,
                    recv_file_stream, recv_msg, send_file_stream, send_msg,
                    sha256_file, tune_socket, CATEGORY_PREFIX)

IDLE_TIMEOUT = 900          # seconds a connection may stay silent
MAX_AUTH_ATTEMPTS = 3
BUSY_MSG = "File is currently being processed by another client. Try again later."

_log_lock = threading.Lock()


def log(msg):
    with _log_lock:
        print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


class StoreError(Exception):
    """A user-facing error; its text is sent to the client."""

class UserStore:
    """users.json: {user: {salt, key, role}} - only salted PBKDF2 keys."""

    def __init__(self, path):
        self.path = path
        self.users = {}
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                self.users = json.load(f)
        else:
            log("users.json not found - creating DEMO users "
                "(admin/admin123, alice/alice123, bob/bob123). "
                "Change these with --add-user!")
            self.add_user("admin", "admin123", "admin")
            self.add_user("alice", "alice123", "user")
            self.add_user("bob", "bob123", "user")

    def add_user(self, name, password, role="user"):
        salt = secrets.token_bytes(16)
        self.users[name] = {"salt": salt.hex(),
                            "key": derive_key(password, salt).hex(),
                            "role": role}
        with open(self.path, "w", encoding="utf-8") as f:
            json.dump(self.users, f, indent=2)

    def get(self, name):
        return self.users.get(name)

class FileLocks:
    """Many concurrent readers (downloads) OR one exclusive writer."""

    def __init__(self):
        self._lock = threading.Lock()
        self._readers = {}
        self._writers = set()

    def acquire(self, key, exclusive):
        with self._lock:
            if key in self._writers:
                return False
            if exclusive:
                if self._readers.get(key, 0) > 0:
                    return False
                self._writers.add(key)
            else:
                self._readers[key] = self._readers.get(key, 0) + 1
            return True

    def release(self, key, exclusive):
        with self._lock:
            if exclusive:
                self._writers.discard(key)
            else:
                self._readers[key] -= 1
                if self._readers[key] <= 0:
                    del self._readers[key]


class FileStore:
    BAD_CHARS = '<>:"|?*\0'

    def __init__(self, root):
        self.root = os.path.abspath(root)
        os.makedirs(self.root, exist_ok=True)
        self.index_path = os.path.join(self.root, ".index.json")
        self.lock = threading.RLock()
        self.index = {"files": {}, "counters": {}}
        if os.path.exists(self.index_path):
            with open(self.index_path, encoding="utf-8") as f:
                self.index = json.load(f)

    def _save(self):
        tmp = self.index_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.index, f, indent=1)
        os.replace(tmp, self.index_path)

    def safe_dir(self, rel):
        """Validate a folder path; return (clean_rel, absolute_path)."""
        rel = (rel or "").replace("\\", "/").strip()
        parts = [p for p in rel.split("/") if p not in ("", ".")]
        for p in parts:
            if p == ".." or p.startswith(".") or any(c in p for c in self.BAD_CHARS):
                raise StoreError("Invalid folder path.")
        absd = os.path.abspath(os.path.join(self.root, *parts))
        if os.path.commonpath([self.root, absd]) != self.root:
            raise StoreError("Invalid folder path.")
        return "/".join(parts), absd

    def clean_name(self, name):
        name = str(name or "").strip()
        if (not name or len(name) > 200 or name.startswith(".")
                or "/" in name or "\\" in name
                or any(c in name for c in self.BAD_CHARS)):
            raise StoreError("Invalid file name.")
        return name

    def abs_path(self, rel):
        return os.path.join(self.root, *rel.split("/"))

    def lookup(self, rel_dir, name, strict=False):
        """
        Find a file by original name (or, unless strict, by stored name).
        Returns (rel_path, meta) or None.  Files that exist on disk but are
        not in the index are exposed under their physical name.
        """
        with self.lock:
            files = self.index["files"]
            for rel, meta in files.items():
                if posixpath.dirname(rel) == rel_dir and meta["original"] == name:
                    return rel, dict(meta)
            rel = posixpath.join(rel_dir, name) if rel_dir else name
            if not strict and rel in files:
                return rel, dict(files[rel])
            if rel not in files and os.path.isfile(self.abs_path(rel)):
                return rel, {"original": name, "owner": None, "sha256": None,
                             "type": file_category(name)}
        return None

    def new_stored_name(self, category, original):
        prefix = CATEGORY_PREFIX[category]
        ext = "".join(c for c in os.path.splitext(original)[1].lower()
                      if c.isalnum() or c == ".")[:10]
        with self.lock:
            n = self.index["counters"].get(prefix, 0) + 1
            self.index["counters"][prefix] = n
            return f"{prefix}S{n:03d}{ext}"

    def add(self, rel_path, meta):
        with self.lock:
            self.index["files"][rel_path] = meta
            self._save()

    def remove(self, rel_path):
        with self.lock:
            self.index["files"].pop(rel_path, None)
            self._save()

    def listdir(self, rel_dir):
        absd = os.path.join(self.root, *rel_dir.split("/")) if rel_dir else self.root
        out = []
        with self.lock, os.scandir(absd) as it:
            entries = sorted(it, key=lambda e: (not e.is_dir(), e.name.lower()))
            for e in entries:
                if e.name.startswith("."):
                    continue
                rel = posixpath.join(rel_dir, e.name) if rel_dir else e.name
                if e.is_dir():
                    out.append({"kind": "dir", "name": e.name,
                                "stored": e.name, "size": 0})
                else:
                    meta = self.index["files"].get(rel, {})
                    out.append({"kind": "file",
                                "name": meta.get("original", e.name),
                                "stored": e.name, "size": e.stat().st_size,
                                "category": meta.get("type", file_category(e.name)),
                                "owner": meta.get("owner") or "-"})
        return out

class FileServer:
    def __init__(self, args):
        self.store = FileStore(args.storage)
        self.users = UserStore(args.users)
        self.locks = FileLocks()
        self.stats = StatsCollector(args.stats)      # analysis module
        self.handlers = set()
        self._hlock = threading.Lock()
        self._fake_secret = secrets.token_bytes(32)
        self.tls_ctx = None
        if args.certfile:
            self.tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.tls_ctx.load_cert_chain(args.certfile, args.keyfile)

    def fake_salt(self, user):
        """Same salt every time for unknown users -> no user enumeration."""
        return hashlib.sha256(self._fake_secret + user.encode()).digest()[:16]

    def active_count(self):
        with self._hlock:
            return sum(1 for h in self.handlers if h.user)

    def serve(self, host, port):
        self.stats.start()                     # analysis starts with server
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, port))
        srv.listen(64)
        srv.settimeout(1.0)                    # lets Ctrl+C work everywhere
        log(f"Server listening on {host}:{port}  (storage: {self.store.root}"
            f"{', TLS' if self.tls_ctx else ', no TLS'})")
        log(f"Clients connect to: {local_ip()}:{port}")
        try:
            while True:
                try:
                    conn, addr = srv.accept()
                except socket.timeout:
                    continue
                tune_socket(conn)
                ClientHandler(self, conn, addr).start()
        except KeyboardInterrupt:
            log("Shutting down...")
        finally:
            srv.close()
            self.stats.stop()
            print("\n" + text_summary(self.stats.rows))
            print(f"Statistics saved to {self.stats.csv_path}")


class ClientHandler(threading.Thread):
    """Serves one client connection."""

    def __init__(self, server, conn, addr):
        super().__init__(daemon=True)
        self.server, self.conn, self.addr = server, conn, addr
        self.store = server.store
        self.user = None
        self.role = None
        self._t_cmd = time.perf_counter()
        self._first_reply = None

    def reply(self, obj):
        send_msg(self.conn, obj)
        if self._first_reply is None:
            self._first_reply = time.perf_counter()

    def _begin(self):
        self._t_cmd = time.perf_counter()
        self._first_reply = None

    def _record(self, op, filename="", nbytes=0, duration=0.0, status="ok",
                extra=""):
        first = self._first_reply or time.perf_counter()
        self.server.stats.record(
            side="server", host=self.addr[0], user=self.user or "",
            operation=op, filename=filename, bytes=nbytes,
            duration_s=round(duration, 6),
            response_time_s=round(first - self._t_cmd, 6), status=status,
            active_clients=self.server.active_count(), extra=extra)

    def _err(self, op, message, filename=""):
        self.reply({"status": "error", "message": message})
        self._record(op, filename, status="error", extra=message)

    def run(self):
        with self.server._hlock:
            self.server.handlers.add(self)
        log(f"Connection from {self.addr[0]}:{self.addr[1]}")
        try:
            if self.server.tls_ctx:
                self.conn = self.server.tls_ctx.wrap_socket(
                    self.conn, server_side=True)
            self.conn.settimeout(IDLE_TIMEOUT)
            if self.authenticate():
                self.command_loop()
        except (ConnectionError, socket.timeout, ssl.SSLError, OSError) as exc:
            log(f"{self.who()} connection ended: {exc}")
        except ProtocolError as exc:
            log(f"{self.who()} protocol error: {exc}")
        except Exception:
            log(f"{self.who()} unexpected error:\n{traceback.format_exc()}")
        finally:
            try:
                self.conn.close()
            except OSError:
                pass
            with self.server._hlock:
                self.server.handlers.discard(self)
            log(f"{self.who()} disconnected")

    def who(self):
        return f"{self.user or '?'}@{self.addr[0]}"

    def authenticate(self):
        srv = self.server
        for attempt in range(1, MAX_AUTH_ATTEMPTS + 1):
            msg = recv_msg(self.conn)
            self._begin()
            if msg.get("cmd") != "auth_begin":
                self._err("auth", "Authentication required.")
                return False
            user = str(msg.get("user", ""))
            rec = srv.users.get(user)
            salt = bytes.fromhex(rec["salt"]) if rec else srv.fake_salt(user)
            nonce = secrets.token_bytes(32)
            self.reply({"status": "challenge", "salt": salt.hex(),
                        "nonce": nonce.hex(), "iterations": PBKDF2_ITERATIONS})
            resp = recv_msg(self.conn)
            good = False
            if rec and resp.get("cmd") == "auth_response":
                expected = auth_proof(bytes.fromhex(rec["key"]), nonce, user)
                good = hmac.compare_digest(expected.encode(),
                                           str(resp.get("proof", "")).encode())
            if good:
                self.user, self.role = user, rec["role"]
                self.reply({"status": "ok", "role": self.role,
                            "message": f"Welcome {user} ({self.role})"})
                self._record("auth", status="ok")
                log(f"{self.who()} authenticated as {self.role}")
                return True
            left = MAX_AUTH_ATTEMPTS - attempt
            self.reply({"status": "error", "message":
                        f"Authentication failed ({left} attempt(s) left)."})
            self._record("auth", status="error", extra="bad credentials")
            log(f"Failed login for '{user}' from {self.addr[0]}")
        return False

    def command_loop(self):
        handlers = {"dir": self.cmd_dir, "upload": self.cmd_upload,
                    "download": self.cmd_download, "delete": self.cmd_delete,
                    "subfolder": self.cmd_subfolder,
                    "report_stats": self.cmd_report_stats}
        while True:
            msg = recv_msg(self.conn)
            self._begin()
            cmd = msg.get("cmd")
            if cmd == "quit":
                self.reply({"status": "ok", "message": "Goodbye"})
                return
            fn = handlers.get(cmd)
            if fn is None:
                self._err(str(cmd), "Unknown command.")
                continue
            try:
                fn(msg)
            except StoreError as exc:
                self._err(cmd, str(exc), str(msg.get("name", msg.get("path", ""))))
            except (KeyError, ValueError, TypeError):
                self._err(cmd, "Malformed request.")

    def cmd_dir(self, msg):
        rel, absd = self.store.safe_dir(msg.get("path", ""))
        if not os.path.isdir(absd):
            raise StoreError("Folder does not exist.")
        self.reply({"status": "ok", "path": rel or "/",
                    "entries": self.store.listdir(rel)})
        self._record("dir", rel or "/")

    def cmd_subfolder(self, msg):
        action = msg.get("action")
        rel, absd = self.store.safe_dir(msg.get("path", ""))
        if not rel:
            raise StoreError("Please give a folder path.")
        if action == "create":
            if os.path.exists(absd):
                raise StoreError("Folder already exists.")
            os.makedirs(absd)
            text = f"Folder '{rel}' created."
        elif action == "delete":
            if not os.path.isdir(absd):
                raise StoreError("Folder does not exist.")
            try:
                os.rmdir(absd)
            except OSError:
                raise StoreError("Folder is not empty - delete its contents first.")
            text = f"Folder '{rel}' deleted."
        else:
            raise StoreError("Usage: subfolder create|delete <path>")
        self.reply({"status": "ok", "message": text})
        self._record("subfolder", rel, extra=action)

    def cmd_delete(self, msg):
        name = self.store.clean_name(msg.get("name"))
        rel_dir, _ = self.store.safe_dir(msg.get("dir", ""))
        found = self.store.lookup(rel_dir, name)
        if not found:
            raise StoreError(f"File '{name}' does not exist on the server.")
        rel_path, meta = found
        if self.role != "admin" and meta.get("owner") != self.user:
            raise StoreError("Permission denied: you can only delete your own files.")
        key = posixpath.join(posixpath.dirname(rel_path), meta["original"])
        if not self.server.locks.acquire(key, True):
            raise StoreError(BUSY_MSG)
        try:
            os.remove(self.store.abs_path(rel_path))
            self.store.remove(rel_path)
        finally:
            self.server.locks.release(key, True)
        self.reply({"status": "ok", "message": f"'{name}' deleted."})
        self._record("delete", name, extra=posixpath.basename(rel_path))

    def cmd_report_stats(self, msg):
        # client-side measurements; no reply is sent
        self.server.stats.add_client_record(
            msg.get("record"), self.user, self.addr[0],
            self.server.active_count())

    def cmd_upload(self, msg):
        name = self.store.clean_name(msg.get("name"))
        size = int(msg.get("size", -1))
        if size < 0:
            raise StoreError("Invalid file size.")
        rel_dir, abs_dir = self.store.safe_dir(msg.get("dir", ""))
        if not os.path.isdir(abs_dir):
            raise StoreError("Remote folder does not exist. "
                             "Create it first: subfolder create <path>")
        key = posixpath.join(rel_dir, name) if rel_dir else name
        if not self.server.locks.acquire(key, True):
            raise StoreError(BUSY_MSG)
        tmp, status, dur, stored = None, None, 0.0, ""
        try:
            found = self.store.lookup(rel_dir, name, strict=True)
            if found:
                if self.role != "admin" and found[1].get("owner") != self.user:
                    raise StoreError("Permission denied: that file belongs "
                                     "to another user.")
                self.reply({"status": "exists", "message":
                            f"'{name}' already exists on the server "
                            f"(stored as {posixpath.basename(found[0])})."})
                if not recv_msg(self.conn).get("overwrite"):
                    self.reply({"status": "cancelled", "message":
                                "Upload cancelled; existing file kept."})
                    status = "cancelled"
                    return
            tmp = os.path.join(abs_dir, f".{secrets.token_hex(6)}.uploading")
            self.reply({"status": "ready"})
            status = "failed"                  # until proven otherwise
            hasher = hashlib.sha256()
            t0 = time.perf_counter()
            with open(tmp, "wb") as f:
                recv_file_stream(self.conn, f, size, hasher=hasher)
            trailer = recv_msg(self.conn)
            dur = time.perf_counter() - t0
            digest = hasher.hexdigest()
            if trailer.get("sha256") != digest:
                status = "error"
                self.reply({"status": "error", "message":
                            "Integrity check failed (SHA-256 mismatch)."})
                return
            category = file_category(name)
            if found:
                rel_path = found[0]
            else:
                stored = self.store.new_stored_name(category, name)
                rel_path = posixpath.join(rel_dir, stored) if rel_dir else stored
            stored = posixpath.basename(rel_path)
            os.replace(tmp, self.store.abs_path(rel_path))
            tmp = None
            self.store.add(rel_path, {
                "original": name, "type": category, "size": size,
                "sha256": digest, "owner": self.user,
                "uploaded": time.strftime("%Y-%m-%d %H:%M:%S")})
            status = "ok"
            self.reply({"status": "ok", "stored": stored, "bytes": size,
                        "seconds": round(dur, 3), "sha256": digest})
            log(f"{self.who()} uploaded {name} -> {stored} "
                f"({size / 1048576:.1f} MB)")
        finally:
            if tmp and os.path.exists(tmp):
                try:
                    os.remove(tmp)
                except OSError:
                    pass
            self.server.locks.release(key, True)
            if status:
                ok = status == "ok"
                self._record("upload", name, size if ok else 0,
                             dur if ok else 0.0, status, f"stored={stored}")

    def cmd_download(self, msg):
        name = self.store.clean_name(msg.get("name"))
        rel_dir, _ = self.store.safe_dir(msg.get("dir", ""))
        offset = int(msg.get("offset", 0))
        expected = msg.get("expected_sha256")
        found = self.store.lookup(rel_dir, name)
        if not found:
            raise StoreError(f"File '{name}' does not exist on the server.")
        rel_path, meta = found
        key = posixpath.join(posixpath.dirname(rel_path), meta["original"])
        if not self.server.locks.acquire(key, False):
            raise StoreError(BUSY_MSG)
        status, sent, dur = None, 0, 0.0
        try:
            absp = self.store.abs_path(rel_path)
            total = os.path.getsize(absp)
            digest = meta.get("sha256")
            if not digest:                          # file not uploaded via us
                digest = sha256_file(absp)
                meta.update(sha256=digest, size=total)
                self.store.add(rel_path, meta)
            if expected and expected != digest:
                status = "changed"
                self.reply({"status": "changed", "message":
                            "File changed on the server since the partial "
                            "download started."})
                return
            if offset < 0 or offset > total:
                raise StoreError("Invalid resume offset.")
            self.reply({"status": "ok", "name": meta["original"],
                        "size": total, "offset": offset, "sha256": digest})
            status = "failed"
            t0 = time.perf_counter()
            with open(absp, "rb") as f:
                f.seek(offset)
                send_file_stream(self.conn, f, total - offset)
            dur = time.perf_counter() - t0
            sent = total - offset
            status = "ok"
            log(f"{self.who()} downloaded {name} ({sent / 1048576:.1f} MB"
                f"{', resumed at ' + str(offset) if offset else ''})")
        finally:
            self.server.locks.release(key, False)
            if status:
                ok = status == "ok"
                self._record("download", name, sent if ok else 0,
                             dur if ok else 0.0, status, f"offset={offset}")

def local_ip():
    """Best-effort LAN address to show in the console (no packets sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def main():
    ap = argparse.ArgumentParser(description="Socket file-sharing server")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--storage", default="server_storage")
    ap.add_argument("--users", default="users.json")
    ap.add_argument("--stats", default="network_stats.csv")
    ap.add_argument("--certfile", help="PEM certificate (enables TLS)")
    ap.add_argument("--keyfile", help="PEM private key (enables TLS)")
    ap.add_argument("--add-user", metavar="NAME", help="add/replace a user")
    ap.add_argument("--role", choices=("user", "admin"), default="user")
    args = ap.parse_args()

    if args.add_user:
        users = UserStore(args.users)
        pw = getpass.getpass(f"Password for {args.add_user}: ")
        if pw != getpass.getpass("Repeat password: "):
            sys.exit("Passwords do not match.")
        users.add_user(args.add_user, pw, args.role)
        print(f"User '{args.add_user}' saved to {args.users}")
        return
    if bool(args.certfile) != bool(args.keyfile):
        sys.exit("--certfile and --keyfile must be used together.")
    FileServer(args).serve(args.host, args.port)


if __name__ == "__main__":
    main()
