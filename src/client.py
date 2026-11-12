#!/usr/bin/env python3
"""
client.py - Command-line client for the socket file-sharing server.

Commands (type 'help' in the shell):
    connect <server_ip> <port>          connect + log in
    upload <local_file> [remote_folder] upload (asks before overwriting)
    download <name> [--dest DIR] [--interrupt PCT]
    resume <name>                       continue an interrupted download
    delete <name>
    dir [remote_folder]
    subfolder create|delete <path>
    stats | disconnect | quit

Remote names may include a folder:  download docs/report.txt
<name> can be the original file name or the server's logical name (TS001.txt).

Bonus (resume): downloads are written to <file>.part (+ .part.json with the
expected size/SHA-256).  If the connection drops, the partial data is kept;
'resume' (or simply repeating 'download') reconnects, sends the number of
bytes already held, and the server continues from that offset.  The finished
file is verified against the server's SHA-256.  '--interrupt 40' deliberately
cuts the connection at 40 % so the feature can be demonstrated.

Scripted use (for load tests):  python client.py --host IP --user alice
    --password alice123 --script commands.txt --yes
"""

import argparse
import getpass
import hashlib
import json
import os
import socket
import ssl
import sys
import time

from analysis import StatsCollector, text_summary
from common import (DEFAULT_PORT, MB, ConnectionClosed, Progress,
                    ProtocolError, TransferAborted, auth_proof, derive_key,
                    human_size, recv_file_stream, recv_msg, send_file_stream,
                    send_msg, tune_socket, CHUNK_SIZE)

HELP = """
  connect <ip> <port>                 connect to the server and log in
  upload <local_file> [remote_folder] upload a file (prompts if it exists)
  download <name> [--dest DIR] [--interrupt PCT]
                                      download (auto-resumes a .part file)
  resume <name>                       resume an interrupted download
  delete <name>                       delete a file on the server
  dir [remote_folder]                 list files and sub-folders
  subfolder create|delete <path>      create / delete a server folder
  stats                               show this client's statistics
  disconnect                          close the connection
  quit                                leave
  <name> may include a folder, e.g.   download docs/notes.txt
"""


class ClientError(Exception):
    pass


def split_remote(path):
    path = path.replace("\\", "/").strip("/")
    folder, _, name = path.rpartition("/")
    return folder, name


class FileClient:
    def __init__(self, download_dir="downloads", use_tls=False, cafile=None,
                 stats_csv="client_stats.csv", auto_yes=False):
        self.sock = None
        self.host = self.port = None
        self.creds = None                    # kept in memory for auto-reconnect
        self.user = None
        self.download_dir = download_dir
        self.use_tls, self.cafile = use_tls, cafile
        self.auto_yes = auto_yes
        self.stats = StatsCollector(stats_csv)   # local client statistics
        self.stats.start()

    def connected(self):
        return self.sock is not None

    def _drop(self):
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
        self.sock = None

    def _open(self, host, port):
        raw = socket.create_connection((host, port), timeout=10)
        tune_socket(raw)
        if self.use_tls:
            ctx = ssl.create_default_context(cafile=self.cafile)
            if not self.cafile:             # self-signed demo certificate
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            raw = ctx.wrap_socket(raw, server_hostname=host)
        raw.settimeout(120)
        self.sock = raw

    def connect(self, host, port, user=None, password=None):
        self._drop()
        t0 = time.perf_counter()
        try:
            self._open(host, port)
        except OSError as exc:
            self.sock = None
            raise ClientError(f"Cannot connect to {host}:{port} - {exc}")
        self.host, self.port = host, port
        print(f"Connected to {host}:{port} "
              f"({1000 * (time.perf_counter() - t0):.0f} ms). Please log in.")
        for _ in range(3):
            if user is None:
                user = input("Username: ").strip()
            if password is None:
                password = getpass.getpass("Password: ")
            if self._authenticate(user, password):
                self.creds, self.user = (user, password), user
                return True
            user = password = None
        self._drop()
        raise ClientError("Too many failed login attempts.")

    def _authenticate(self, user, password):
        t0 = time.perf_counter()
        send_msg(self.sock, {"cmd": "auth_begin", "user": user})
        ch = recv_msg(self.sock)
        rt = time.perf_counter() - t0
        if ch.get("status") != "challenge":
            print("Error:", ch.get("message", "login refused"))
            return False
        key = derive_key(password, bytes.fromhex(ch["salt"]))
        # the password itself never leaves this machine
        send_msg(self.sock, {"cmd": "auth_response", "proof":
                             auth_proof(key, bytes.fromhex(ch["nonce"]), user)})
        res = recv_msg(self.sock)
        if res.get("status") == "ok":
            print(res["message"])
            self._rec("auth", "", 0, time.perf_counter() - t0, rt, "ok")
            return True
        print("Error:", res.get("message"))
        return False

    def _ensure(self):
        """Reconnect with cached credentials if the link was dropped."""
        if self.sock:
            return
        if not self.creds:
            raise ClientError("Not connected. Use: connect <ip> <port>")
        print(f"Reconnecting to {self.host}:{self.port} ...")
        self.connect(self.host, self.port, *self.creds)

    def _rec(self, op, filename, nbytes, duration, resp_time, status, extra=""):
        rec = dict(operation=op, filename=filename, bytes=nbytes,
                   duration_s=round(duration, 6),
                   response_time_s=round(resp_time, 6), status=status,
                   extra=extra)
        self.stats.record(side="client", host=self.host or "", user=self.user or
                          "", **rec)
        if self.sock and op != "auth":          # share with the server's module
            try:
                send_msg(self.sock, {"cmd": "report_stats", "record": rec})
            except OSError:
                pass

    def _simple(self, op, msg, filename=""):
        self._ensure()
        t0 = time.perf_counter()
        send_msg(self.sock, msg)
        res = recv_msg(self.sock)
        rt = time.perf_counter() - t0
        self._rec(op, filename, 0, rt, rt, res.get("status", "error"))
        return res

    def dir(self, path=""):
        res = self._simple("dir", {"cmd": "dir", "path": path}, path or "/")
        if res["status"] != "ok":
            return print("Error:", res["message"])
        print(f"Remote folder: {res['path']}")
        print(f"  {'TYPE':<5} {'STORED NAME':<16} {'ORIGINAL NAME':<30}"
              f"{'SIZE':>10}  OWNER")
        if not res["entries"]:
            print("  (empty)")
        for e in res["entries"]:
            if e["kind"] == "dir":
                print(f"  {'DIR':<5} {e['name'] + '/':<16}")
            else:
                print(f"  {'FILE':<5} {e['stored']:<16} {e['name']:<30}"
                      f"{human_size(e['size']):>10}  {e['owner']}")

    def subfolder(self, action, path):
        if action not in ("create", "delete"):
            raise ClientError("Usage: subfolder create|delete <path>")
        res = self._simple("subfolder", {"cmd": "subfolder", "action": action,
                                         "path": path}, path)
        print(res.get("message", "Error"))

    def delete(self, remote):
        folder, name = split_remote(remote)
        res = self._simple("delete", {"cmd": "delete", "name": name,
                                      "dir": folder}, name)
        print(res.get("message", "Error"))

    def upload(self, local, remote_folder=""):
        local = os.path.expanduser(local)
        if not os.path.isfile(local):
            raise ClientError(f"Local file not found: {local}")
        self._ensure()
        name, size = os.path.basename(local), os.path.getsize(local)
        t_cmd = time.perf_counter()
        send_msg(self.sock, {"cmd": "upload", "name": name, "size": size,
                             "dir": remote_folder})
        res = recv_msg(self.sock)
        rt = time.perf_counter() - t_cmd          # response time
        if res["status"] == "exists":
            print(res["message"])
            yes = self.auto_yes or input("Overwrite? [y/N]: ").strip().lower() in ("y", "yes")
            send_msg(self.sock, {"overwrite": yes})
            res = recv_msg(self.sock)
        if res["status"] != "ready":
            print(res.get("message", "Upload refused."))
            self._rec("upload", name, 0, 0, rt,
                      "cancelled" if res["status"] == "cancelled" else "error")
            return
        hasher = hashlib.sha256()
        prog = Progress(f"Uploading {name}", size)
        t0 = time.perf_counter()
        try:
            with open(local, "rb") as f:
                send_file_stream(self.sock, f, size, prog, hasher)
            send_msg(self.sock, {"sha256": hasher.hexdigest()})
            final = recv_msg(self.sock)
        except (OSError, ConnectionClosed):
            prog.finish()
            self._drop()
            self._rec("upload", name, 0, 0, rt, "failed")
            raise ClientError("Connection lost during upload.")
        dur = time.perf_counter() - t0
        prog.finish()
        if final["status"] != "ok":
            print("Error:", final.get("message"))
            self._rec("upload", name, 0, 0, rt, "error")
            return
        print(f"Uploaded {name} as {final['stored']}: {human_size(size)} in "
              f"{dur:.2f} s = {size / MB / max(dur, 1e-9):.2f} MB/s "
              f"(server verified SHA-256)")
        self._rec("upload", name, size, dur, rt, "ok",
                  f"stored={final['stored']}")
        
    def download(self, remote, dest=None, interrupt_pct=None):
        self._ensure()
        folder, name = split_remote(remote)
        dest = dest or self.download_dir
        os.makedirs(dest, exist_ok=True)
        local = os.path.join(dest, name)
        part, meta_path = local + ".part", local + ".part.json"

        offset, saved = 0, None
        if os.path.exists(part) and os.path.exists(meta_path):
            try:
                with open(meta_path) as f:
                    saved = json.load(f)
                offset = os.path.getsize(part)
                if offset > saved["size"]:
                    raise ValueError
            except (OSError, ValueError, KeyError):
                saved, offset = None, 0

        for attempt in (1, 2):
            req = {"cmd": "download", "name": name, "dir": folder,
                   "offset": offset}
            if offset and saved:
                req["expected_sha256"] = saved["sha256"]
            t_cmd = time.perf_counter()
            send_msg(self.sock, req)
            res = recv_msg(self.sock)
            rt = time.perf_counter() - t_cmd
            if res["status"] == "changed" and attempt == 1:
                print("Server copy changed - restarting download from 0.")
                _silent_remove(part, meta_path)
                offset, saved = 0, None
                continue
            break
        if res["status"] != "ok":
            print("Error:", res.get("message"))
            self._rec("download", name, 0, 0, rt, "error")
            return

        total, digest = res["size"], res["sha256"]
        with open(meta_path, "w") as f:
            json.dump({"sha256": digest, "size": total, "name": name}, f)

        hasher = hashlib.sha256()
        if offset:
            print(f"Found partial file: {human_size(offset)} of "
                  f"{human_size(total)}. Resuming at byte {offset}.")
            with open(part, "rb") as f:          # re-hash what we already have
                while True:
                    chunk = f.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    hasher.update(chunk)

        abort_after = None
        if interrupt_pct is not None:
            target = int(total * interrupt_pct / 100)
            if target > offset:
                abort_after = target - offset

        prog = Progress(f"Downloading {name}", total, start=offset)
        t0 = time.perf_counter()
        status, err = "ok", None
        with open(part, "ab" if offset else "wb") as f:
            try:
                recv_file_stream(self.sock, f, total - offset, prog, hasher,
                                 abort_after)
            except TransferAborted:
                status, err = "interrupted", "Connection deliberately cut."
            except (OSError, ConnectionClosed) as exc:
                status, err = "interrupted", f"Connection lost ({exc})."
        dur = time.perf_counter() - t0
        prog.finish()
        got = os.path.getsize(part) - offset

        if status != "ok":
            self._drop()                        # partial data stays on disk
            print(f"{err} Kept {human_size(offset + got)} of "
                  f"{human_size(total)} in {part}")
            print(f"Use:  resume {remote}")
            self._rec("download", name, got, dur, rt, "interrupted",
                      f"offset={offset}")
            return

        if hasher.hexdigest() != digest:
            _silent_remove(part, meta_path)
            print("ERROR: SHA-256 mismatch - corrupted download discarded.")
            self._rec("download", name, got, dur, rt, "error", "sha mismatch")
            return
        os.replace(part, local)
        _silent_remove(meta_path)
        note = f" (resumed; only {human_size(got)} transferred)" if offset else ""
        print(f"Downloaded {name} to {local}: {human_size(total)}{note}\n"
              f"  this session: {dur:.2f} s = {got / MB / max(dur, 1e-9):.2f} MB/s\n"
              f"  SHA-256 verified: {digest}")
        self._rec("download", name, got, dur, rt, "ok", f"offset={offset}")

    def close(self):
        if self.sock:
            try:
                send_msg(self.sock, {"cmd": "quit"})
                recv_msg(self.sock)
            except (OSError, ProtocolError):
                pass
        self._drop()
        self.stats.stop()


def _silent_remove(*paths):
    for p in paths:
        try:
            os.remove(p)
        except OSError:
            pass

def tokenize(line):
    import shlex
    return [t.strip("\"'") for t in shlex.split(line, posix=False)]


def run_command(cl, line):
    """Execute one command line. Returns False when the user wants to quit."""
    try:
        parts = tokenize(line)
    except ValueError:
        print("Could not parse that line (unbalanced quotes?).")
        return True
    if not parts:
        return True
    cmd, args = parts[0].lower(), parts[1:]
    try:
        if cmd in ("quit", "exit"):
            return False
        elif cmd == "help":
            print(HELP)
        elif cmd == "connect":
            if len(args) != 2 or not args[1].isdigit():
                raise ClientError("Usage: connect <server_ip> <port>")
            cl.connect(args[0], int(args[1]))
        elif cmd == "disconnect":
            cl.close()
            print("Disconnected.")
        elif cmd == "upload":
            if not 1 <= len(args) <= 2:
                raise ClientError("Usage: upload <local_file> [remote_folder]")
            cl.upload(args[0], args[1] if len(args) > 1 else "")
        elif cmd in ("download", "resume"):
            dest, pct, names = None, None, []
            it = iter(args)
            for a in it:
                if a == "--dest":
                    dest = next(it, None)
                elif a == "--interrupt":
                    pct = float(next(it, "0"))
                else:
                    names.append(a)
            if len(names) != 1:
                raise ClientError(f"Usage: {cmd} <name> [--dest DIR] "
                                  "[--interrupt PCT]")
            cl.download(names[0], dest, pct)
        elif cmd == "delete":
            if len(args) != 1:
                raise ClientError("Usage: delete <name>")
            cl.delete(args[0])
        elif cmd == "dir":
            cl.dir(args[0] if args else "")
        elif cmd == "subfolder":
            if len(args) != 2:
                raise ClientError("Usage: subfolder create|delete <path>")
            cl.subfolder(args[0].lower(), args[1])
        elif cmd == "stats":
            print(text_summary(cl.stats.rows))
        else:
            print(f"Unknown command '{cmd}'. Type 'help'.")
    except ClientError as exc:
        print("Error:", exc)
    except (ConnectionError, socket.timeout, ssl.SSLError, ProtocolError) as exc:
        cl._drop()
        print(f"Connection lost: {exc}. Reconnect with 'connect' "
              "(downloads can be resumed).")
    except (ValueError, KeyError) as exc:
        print("Bad input:", exc)
    return True


def main():
    ap = argparse.ArgumentParser(description="File-sharing client")
    ap.add_argument("--host")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--user")
    ap.add_argument("--password", help="avoid on shared machines; prompts if omitted")
    ap.add_argument("--downloads", default="downloads")
    ap.add_argument("--stats", default="client_stats.csv")
    ap.add_argument("--tls", action="store_true", help="server uses TLS")
    ap.add_argument("--cafile", help="CA/cert to trust (otherwise unverified)")
    ap.add_argument("--script", help="file with one command per line")
    ap.add_argument("--yes", action="store_true", help="auto-answer overwrite prompts")
    args = ap.parse_args()

    cl = FileClient(args.downloads, args.tls, args.cafile, args.stats, args.yes)
    try:
        if args.host:
            try:
                cl.connect(args.host, args.port, args.user, args.password)
            except (ClientError, EOFError) as exc:
                print("Error:", exc or "login cancelled")
        if args.script:
            with open(args.script, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        print(f"\n> {line}")
                        if not run_command(cl, line):
                            break
        else:
            print("File-sharing client. Type 'help' for commands.")
            while True:
                try:
                    line = input("cloud> ")
                except EOFError:
                    break
                if not run_command(cl, line):
                    break
    except KeyboardInterrupt:
        print()
    finally:
        cl.close()
        print(f"Client statistics saved to {args.stats}")


if __name__ == "__main__":
    main()
