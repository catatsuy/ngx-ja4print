# SPDX-License-Identifier: MIT
"""Create synthetic ClientHello corpus seeds for libFuzzer."""

import struct
import sys
from pathlib import Path


def u16(value):
    return struct.pack("!H", value)


def vec16(data):
    return u16(len(data)) + data


def extension(kind, data):
    return u16(kind) + vec16(data)


def client_hello(ciphers, extensions=None):
    body = b"\x03\x03" + bytes(32) + b"\x00"
    body += vec16(b"".join(u16(cipher) for cipher in ciphers))
    body += b"\x01\x00"  # null compression
    if extensions is not None:
        body += vec16(extensions)
    return b"\x01" + len(body).to_bytes(3, "big") + body


def main():
    corpus = Path(sys.argv[1])
    corpus.mkdir(parents=True, exist_ok=True)

    extensions = (
        extension(0x0000, vec16(b"\x00" + vec16(b"example.com")))
        + extension(0x0010, vec16(b"\x02h2\x08http/1.1"))
        + extension(0x002B, b"\x04\x03\x04\x03\x03")
        + extension(0x000D, vec16(b"\x04\x03\x08\x04\x0a\x0a"))
        + extension(0x0A0A, b"")
        + extension(0xFE0D, b"\x00")
    )
    seeds = {
        "legacy-tls": client_hello([0x002F, 0x0035]),
        "tls13": client_hello([0x0A0A, 0x1301, 0x1302], extensions),
        "large-lists": client_hello([0x1301] * 300, extensions),
        "truncated": client_hello([0x1301], extensions)[:-1],
    }
    for name, data in seeds.items():
        (corpus / name).write_bytes(data)


if __name__ == "__main__":
    main()
