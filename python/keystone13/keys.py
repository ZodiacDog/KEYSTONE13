# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
# KEYSTONE13 · contributor: Korg (AI assistant)
"""Reading and writing 32-byte chain keys (raw bytes or 64 hex characters)."""

from __future__ import annotations

import os
import secrets

from .crypto import KEY_SIZE, ChainKeyError


def parse_key(data: bytes) -> bytes:
    if len(data) == KEY_SIZE:
        return data
    text = data.decode("ascii", errors="replace").strip()
    if len(text) == 2 * KEY_SIZE:
        try:
            return bytes.fromhex(text)
        except ValueError:
            pass
    raise ChainKeyError(f"a key file must hold {KEY_SIZE} raw bytes or {2 * KEY_SIZE} hex characters")


def read_key(path: str) -> bytes:
    with open(path, "rb") as handle:
        return parse_key(handle.read())


def write_new_key(path: str) -> bytes:
    """Create a new random key file (hex, mode 0600). Refuses to overwrite."""
    key = secrets.token_bytes(KEY_SIZE)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as handle:
        handle.write(key.hex() + "\n")
    return key
