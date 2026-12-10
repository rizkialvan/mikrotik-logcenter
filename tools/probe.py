#!/usr/bin/env python3
"""Uji cepat: apakah layanan API RouterOS menjawab.

Pemakaian:  python3 probe.py <host> [port]
Kalau service API punya address-list restriction, koneksi TCP bisa terbuka
tetapi router tidak menjawab apa pun — di sinilah bedanya.
"""
import socket
import struct
import sys


def enc(words):
    b = bytearray()
    for w in words:
        x = w.encode()
        b += struct.pack("<I", len(x)) + x
    return bytes(b) + b"\x00"


def probe(host, port):
    try:
        s = socket.create_connection((host, port), timeout=6)
    except OSError as exc:
        print(f"{host}:{port} -> connect gagal: {exc}")
        return False
    s.settimeout(6)
    s.sendall(enc(["/login"]))
    try:
        data = s.recv(512)
        print(f"{host}:{port} -> balas {len(data)} byte: {data[:80]!r}")
        return True
    except socket.timeout:
        print(f"{host}:{port} -> TCP terbuka tapi router diam (kemungkinan "
              f"dibatasi /ip service api address=)")
        return False
    finally:
        s.close()


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("pemakaian: probe.py <host> [port]", file=sys.stderr)
        sys.exit(2)
    ok = probe(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 8728)
    sys.exit(0 if ok else 1)
