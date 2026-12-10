#!/usr/bin/env python3
"""Klien RouterOS API minimal (stdlib) untuk baca/tulis config.

Kredensial TIDAK disimpan di repo. Sumbernya environment variable:
    ROUTER_HOST, ROUTER_USER, ROUTER_PASS, ROUTER_PORT (default 8728)
atau file env terpisah:  ROS_ENV=/path/ke/file.env  (format KEY=VALUE, chmod 600)

Pemakaian:
    ROUTER_HOST=192.0.2.1 ROUTER_USER=api ROUTER_PASS=... python3 ros.py read
    python3 ros.py run "/system/identity/print"
"""
from __future__ import annotations

import hashlib
import json
import os
import socket
import sys

ENV_PATH = os.environ.get("ROS_ENV", "")


def load_env(path: str) -> dict:
    out = {}
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def _enc_len(n: int) -> bytes:
    """RouterOS API: panjang <0x80 satu byte, <0x4000 dua byte, <0x200000 tiga byte."""
    if n < 0x80:
        return bytes([n])
    if n < 0x4000:
        return bytes([(n >> 8) | 0x80, n & 0xFF])
    if n < 0x200000:
        return bytes([(n >> 16) | 0xC0, (n >> 8) & 0xFF, n & 0xFF])
    return bytes([(n >> 24) | 0xE0, (n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF])


def _enc(words) -> bytes:
    buf = bytearray()
    for w in words:
        b = w.encode() if isinstance(w, str) else w
        buf += _enc_len(len(b)) + b
    buf += b"\x00"
    return bytes(buf)


class Ros:
    def __init__(self, host, user, password, port=8728, timeout=10):
        self.sock = socket.create_connection((host, int(port)), timeout=timeout)
        self._login(user, password)

    def _read_len(self) -> int:
        b = self.sock.recv(1)
        if not b:
            raise ConnectionError("koneksi ditutup router")
        n = b[0]
        if n & 0x80 == 0:
            return n
        if n & 0xC0 == 0x80:
            return ((n & ~0xC0) << 8) + self.sock.recv(1)[0]
        if n & 0xE0 == 0xC0:
            rest = self.sock.recv(2)
            return ((n & ~0xE0) << 16) + (rest[0] << 8) + rest[1]
        rest = self.sock.recv(3)
        return ((n & ~0xF0) << 24) + (rest[0] << 16) + (rest[1] << 8) + rest[2]

    def _read_sentence(self):
        words = []
        while True:
            ln = self._read_len()
            if ln == 0:
                return words
            data = b""
            while len(data) < ln:
                chunk = self.sock.recv(ln - len(data))
                if not chunk:
                    raise ConnectionError("koneksi putus")
                data += chunk
            words.append(data.decode("utf-8", "replace"))

    def _login(self, user, password):
        self.sock.sendall(_enc(["/login", f"=name={user}", f"=password={password}"]))
        sent = self._read_sentence()
        if sent and sent[0] == "!done":
            return
        if sent and sent[0] == "!trap":
            # RouterOS lama: login challenge MD5
            ret = next((w[5:] for w in sent if w.startswith("=ret=")), None)
            if ret:
                chal = hashlib.md5((password + ret).encode()).hexdigest()
                self.sock.sendall(_enc(["/login", f"=name={user}",
                                        f"=response=00{chal}"]))
                if self._read_sentence()[0] == "!done":
                    return
        raise PermissionError(f"login API gagal: {sent}")

    def call(self, words):
        self.sock.sendall(_enc(words))
        rows, trap = [], None
        while True:
            s = self._read_sentence()
            if not s:
                continue
            if s[0] == "!re":
                row = {}
                for w in s[1:]:
                    if w.startswith("="):
                        k, _, v = w[1:].partition("=")
                        row[k] = v
                rows.append(row)
            elif s[0] == "!trap":
                trap = s
            elif s[0] == "!done":
                return rows, trap

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def main(argv):
    env = dict(os.environ)
    if ENV_PATH:
        env.update(load_env(ENV_PATH))
    host = env.get("ROUTER_HOST", "")
    user = env.get("ROUTER_USER", "")
    pw = env.get("ROUTER_PASS", "")
    port = env.get("ROUTER_PORT", "8728")
    if not (host and user and pw):
        print("set ROUTER_HOST, ROUTER_USER, ROUTER_PASS (atau ROS_ENV=/path/file.env)",
              file=sys.stderr)
        return 2
    api = Ros(host, user, pw, port)
    try:
        if argv and argv[0] == "read":
            out = {}
            rows, trap = api.call(["/system/identity/print"])
            out["identity"] = rows[0] if rows else trap
            rows, trap = api.call(["/system/resource/print"])
            if rows:
                out["version"] = rows[0].get("version")
                out["uptime"] = rows[0].get("uptime")
                out["board"] = rows[0].get("board-name")
            rows, _ = api.call(["/ip/address/print"])
            out["addresses"] = [{"address": r.get("address"),
                                 "interface": r.get("interface")} for r in rows]
            rows, _ = api.call(["/system/logging/print"])
            out["logging_rules"] = [{k: v for k, v in r.items()
                                     if k in ("topics", "action", "prefix")} for r in rows]
            rows, _ = api.call(["/system/logging/action/print"])
            out["logging_actions"] = [{k: v for k, v in r.items()
                                       if k in ("name", "target", "remote",
                                                "remote-port", "remote-protocol")}
                                      for r in rows]
            print(json.dumps(out, indent=2))
            return 0
        if argv and argv[0] == "run":
            cmd = argv[1].split()
            rows, trap = api.call(cmd)
            print(json.dumps({"rows": rows, "trap": trap}, indent=2))
            return 0 if not trap else 1
        print(__doc__)
        return 2
    finally:
        api.close()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))