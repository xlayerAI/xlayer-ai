"""A from-scratch, dependency-free SHA-256 implementation.

This is a faithful implementation of FIPS 180-4 written so that the internal
compression state can be seeded from an existing digest. That capability is what
makes a *hash length extension attack* possible (see ``length_extension.py``).

The public :func:`sha256` matches ``hashlib.sha256`` for every input; the module
is validated against ``hashlib`` in ``test_sha256.py``.
"""

from __future__ import annotations

import struct
from typing import List, Sequence

# First 32 bits of the fractional parts of the cube roots of the first 64 primes.
K = [
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
]

# First 32 bits of the fractional parts of the square roots of the first 8 primes.
INITIAL_STATE = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
]

MASK32 = 0xFFFFFFFF


def _rotr(value: int, shift: int) -> int:
    return ((value >> shift) | (value << (32 - shift))) & MASK32


def _compress(state: List[int], block: bytes) -> List[int]:
    """Run the SHA-256 compression function on one 64-byte block."""
    w = list(struct.unpack(">16I", block)) + [0] * 48
    for i in range(16, 64):
        s0 = _rotr(w[i - 15], 7) ^ _rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = _rotr(w[i - 2], 17) ^ _rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & MASK32

    a, b, c, d, e, f, g, h = state
    for i in range(64):
        S1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
        ch = (e & f) ^ (~e & g)
        temp1 = (h + S1 + ch + K[i] + w[i]) & MASK32
        S0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        temp2 = (S0 + maj) & MASK32

        h, g, f = g, f, e
        e = (d + temp1) & MASK32
        d, c, b = c, b, a
        a = (temp1 + temp2) & MASK32

    return [(x + y) & MASK32 for x, y in zip(state, [a, b, c, d, e, f, g, h])]


def sha256_padding(message_length: int) -> bytes:
    """Return the Merkle-Damgard padding for a message of ``message_length`` bytes.

    The padding is a single ``0x80`` byte, then ``0x00`` bytes until the total
    length is 56 mod 64, then the original message length in *bits* as a 64-bit
    big-endian integer.
    """
    pad = b"\x80"
    pad += b"\x00" * ((56 - (message_length + 1) % 64) % 64)
    pad += struct.pack(">Q", (message_length * 8) & 0xFFFFFFFFFFFFFFFF)
    return pad


def sha256(message: bytes) -> str:
    """Return the hex digest of ``message`` (matches ``hashlib.sha256``)."""
    if isinstance(message, str):
        message = message.encode()
    state = list(INITIAL_STATE)
    padded = message + sha256_padding(len(message))
    for i in range(0, len(padded), 64):
        state = _compress(state, padded[i:i + 64])
    return "".join(f"{h:08x}" for h in state)


def state_from_digest(digest_hex: str) -> List[int]:
    """Recover the eight 32-bit internal state words from a hex digest.

    Because a SHA-256 digest is simply the internal state after the final block,
    this reconstruction is exact -- and it is the crux of the length extension
    attack, letting us resume hashing from where the victim's hash finished.
    """
    if len(digest_hex) != 64:
        raise ValueError("a SHA-256 digest is 64 hex characters")
    return [int(digest_hex[i:i + 8], 16) for i in range(0, 64, 8)]


def sha256_from_state(
    state: Sequence[int],
    already_hashed_bytes: int,
    extra_message: bytes,
) -> str:
    """Continue a SHA-256 computation from a recovered internal ``state``.

    ``already_hashed_bytes`` is the number of bytes the original hasher had
    already absorbed (including its own glue padding) -- it must be a multiple of
    64. ``extra_message`` is the new data to append. The returned digest equals
    ``SHA256`` of (original absorbed bytes || ``extra_message``).
    """
    if already_hashed_bytes % 64 != 0:
        raise ValueError("already_hashed_bytes must be a whole number of 64-byte blocks")
    state = list(state)
    total_length = already_hashed_bytes + len(extra_message)
    padded = extra_message + sha256_padding(total_length)
    for i in range(0, len(padded), 64):
        state = _compress(state, padded[i:i + 64])
    return "".join(f"{h:08x}" for h in state)
