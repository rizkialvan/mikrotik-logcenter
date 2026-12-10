#!/usr/bin/env python3
"""Terapkan logging RouterOS -> collector log (idempotent).

Konfigurasi lewat environment:
    LOGCENTER_HOST   (wajib)  IP/host collector
    LOGCENTER_PORT   default  514
    ROUTER_SRC       (opsional) source-address yang dipakai router
    LOG_TOPICS       default  account,error,critical   (satu rule per topic)
    ACTION_NAME      default  logcenter

Kredensial router: ROUTER_HOST / ROUTER_USER / ROUTER_PASS (atau ROS_ENV=file).

Contoh:
    LOGCENTER_HOST=192.0.2.10 ROUTER_SRC=192.0.2.1 \
    ROUTER_HOST=192.0.2.1 ROUTER_USER=api ROUTER_PASS=secret \
    python3 apply_logging.py
"""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ros import Ros, load_env  # noqa: E402

COLLECTOR = os.environ.get("LOGCENTER_HOST", "")
PORT = os.environ.get("LOGCENTER_PORT", "514")
SRC = os.environ.get("ROUTER_SRC", "")
ACTION = os.environ.get("ACTION_NAME", "logcenter")
TOPICS = [t.strip() for t in os.environ.get("LOG_TOPICS", "account,error,critical").split(",") if t.strip()]

if not COLLECTOR:
    print("LOGCENTER_HOST wajib diisi", file=sys.stderr)
    sys.exit(2)

env = dict(os.environ)
if os.environ.get("ROS_ENV"):
    env.update(load_env(os.environ["ROS_ENV"]))
for k in ("ROUTER_HOST", "ROUTER_USER", "ROUTER_PASS"):
    if not env.get(k):
        print(f"{k} wajib diisi", file=sys.stderr)
        sys.exit(2)

api = Ros(env["ROUTER_HOST"], env["ROUTER_USER"], env["ROUTER_PASS"],
          env.get("ROUTER_PORT", "8728"))
try:
    rules, _ = api.call(["/system/logging/print", "?action=" + ACTION])
    for r in rules:
        api.call(["/system/logging/remove", "=.id=" + r[".id"]])
        print("hapus rule lama", r.get("topics"), "->", r.get(".id"))

    actions, _ = api.call(["/system/logging/action/print", "?name=" + ACTION])
    for a in actions:
        api.call(["/system/logging/action/remove", "=.id=" + a[".id"]])
        print("hapus action lama", a[".id"])

    words = ["/system/logging/action/add", "=name=" + ACTION, "=target=remote",
             "=remote=" + COLLECTOR, "=remote-port=" + PORT,
             "=remote-protocol=tcp", "=syslog-facility=local0",
             "=syslog-time-format=iso8601", "=remote-log-format=syslog"]
    if SRC:
        words.append("=src-address=" + SRC)
    _, trap = api.call(words)
    if trap:
        print("GAGAL tambah action:", trap, file=sys.stderr)
        sys.exit(1)
    print("action dibuat:", ACTION)

    for t in TOPICS:  # satu rule per topic (koma = AND, bukan OR)
        _, trap = api.call(["/system/logging/add", "=topics=" + t, "=action=" + ACTION])
        if trap:
            print("GAGAL tambah rule", t, trap, file=sys.stderr)
            sys.exit(1)
        print("rule ditambahkan:", t)

    act, _ = api.call(["/system/logging/action/print", "?name=" + ACTION])
    rl, _ = api.call(["/system/logging/print"])
    print(json.dumps({
        "action": act,
        "rules": [{"topics": r.get("topics"), "action": r.get("action")} for r in rl],
    }, indent=2))
finally:
    api.close()
