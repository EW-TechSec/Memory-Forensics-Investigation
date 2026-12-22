#!/usr/bin/env python3
"""Decode a PowerShell stager stored in a registry value, without running it.

Input: the JSON output of
    vol -r json -f <image> windows.registry.printkey --key '<key>'
and the name of the value that holds the Base64 payload.

Steps (each is a decode, nothing is executed):
  1. Base64 decode the value and read it as UTF-16LE (PowerShell -EncodedCommand style).
  2. Find the inner Base64 blob, Base64 decode it and gunzip it.
  3. Find the Base64 shellcode inside the inner script and decode it.
  4. Look for a sockaddr_in loaded with "mov r12, imm64" (bytes 49 BC 02 00) and print
     the IP address and port it connects to.

Usage: decode_stager.py <printkey.json> <value-name> <output-dir>
Run it with "python3 -I" when the input comes from untrusted evidence.
"""
import base64
import gzip
import hashlib
import json
import pathlib
import re
import socket
import struct
import sys


def walk(rows):
    for row in rows:
        yield row
        yield from walk(row.get("__children", []))


def main(json_path, value_name, out_dir):
    out = pathlib.Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    rows = json.loads(pathlib.Path(json_path).read_text())
    data = next(r["Data"] for r in walk(rows) if r.get("Name") == value_name)

    outer = base64.b64decode(data.strip('"')).decode("utf-16-le")
    (out / "stage1-outer.ps1.txt").write_text(outer)

    blob = re.search(r"FromBase64String\(''([A-Za-z0-9+/=]+)''\)", outer).group(1)
    inner = gzip.decompress(base64.b64decode(blob)).decode("latin-1")
    (out / "stage2-inner.ps1.txt").write_text(inner)

    sc_b64 = re.search(r"FromBase64String\([\"']([A-Za-z0-9+/=]+)[\"']\)", inner).group(1)
    shellcode = base64.b64decode(sc_b64)
    (out / "stage3-shellcode.bin").write_bytes(shellcode)

    print(f"stage 1 (outer script): {len(outer)} characters")
    print(f"stage 2 (inner script): {len(inner)} characters")
    print(f"stage 3 (shellcode):    {len(shellcode)} bytes, sha256 {hashlib.sha256(shellcode).hexdigest()}")
    print(f"first 16 bytes:         {shellcode[:16].hex(' ')}")

    i = shellcode.find(bytes.fromhex("49bc0200"))
    if i >= 0:
        port = struct.unpack(">H", shellcode[i + 4:i + 6])[0]
        ip = socket.inet_ntoa(shellcode[i + 6:i + 10])
        print(f"connect target:         {ip}:{port} (sockaddr_in loaded by mov r12 at offset {i})")
    else:
        print("connect target:         no sockaddr_in pattern found")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    main(*sys.argv[1:])
