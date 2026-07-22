"""Correctness tests for the SHA-256 implementation and the length extension attack.

Run with ``python3 test_sha256.py`` (no third-party dependencies required).
"""

import hashlib
import os
import unittest

from sha256 import sha256
from length_extension import extend


class TestSha256(unittest.TestCase):
    def test_known_vectors(self):
        vectors = {
            b"": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            b"abc": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            b"The quick brown fox jumps over the lazy dog":
                "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592",
        }
        for message, expected in vectors.items():
            self.assertEqual(sha256(message), expected)

    def test_matches_hashlib_across_lengths(self):
        # Exercise every block-boundary case: short, exactly 55/56/64, multi-block.
        for length in list(range(0, 130)) + [200, 256, 1000]:
            message = os.urandom(length)
            self.assertEqual(sha256(message), hashlib.sha256(message).hexdigest(),
                             f"mismatch at length {length}")


class TestLengthExtension(unittest.TestCase):
    def test_forgery_verifies_against_real_secret(self):
        # Simulate a server that signs with a secret we (the attacker) never see.
        for secret in (b"key", b"a-longer-secret-value", os.urandom(37)):
            original_message = b"supersecret.rb"
            append = b"../key.txt"
            legit_signature = hashlib.sha256(secret + original_message).hexdigest()

            forgery = extend(legit_signature, original_message, append, len(secret))

            # The server recomputes SHA256(secret || forged_message); it must match.
            server_view = hashlib.sha256(secret + forgery.forged_message).hexdigest()
            self.assertEqual(server_view, forgery.forged_signature)
            self.assertTrue(forgery.forged_message.startswith(original_message))
            self.assertTrue(forgery.forged_message.endswith(append))

    def test_wrong_key_length_does_not_verify(self):
        secret = b"sixteen-byte-key"  # 16 bytes
        original_message = b"supersecret.rb"
        append = b"../key.txt"
        legit_signature = hashlib.sha256(secret + original_message).hexdigest()

        forgery = extend(legit_signature, original_message, append, len(secret) + 1)
        server_view = hashlib.sha256(secret + forgery.forged_message).hexdigest()
        self.assertNotEqual(server_view, forgery.forged_signature)


if __name__ == "__main__":
    unittest.main(verbosity=2)
