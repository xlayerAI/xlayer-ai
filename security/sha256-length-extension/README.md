# SHA-256 Hash Length Extension Attack

A dependency-free, from-scratch SHA-256 implementation and a length extension
attack built on top of it. Written for security education and CTF-style exercises
(e.g. PentesterLab's "Simple Sign 3000"), where a service authenticates data with
`signature = SHA256(secret || message)` and treats the secret as a key.

## Why the attack works

SHA-256 is a Merkle–Damgård hash: it absorbs the message 64 bytes at a time and its
final digest **is** its internal 256-bit state. If you know `message` and
`SHA256(secret || message)` — but not `secret` — you can:

1. Reconstruct the internal state from the known digest.
2. Reproduce the padding SHA-256 appended after `secret || message` (the *glue
   padding*), which depends only on the total length.
3. Resume hashing from that state, appending any bytes you like, and finalize.

The result is a valid signature for `message || glue_padding || append` without ever
learning the secret. The only unknown is the secret's **length**, which you recover
by trying each candidate until the server accepts one.

This is why `SHA256(secret || message)` is not a secure MAC. The correct primitive
is **HMAC-SHA-256**, which is immune to this attack.

## Files

| File | Purpose |
| --- | --- |
| `sha256.py` | FIPS 180-4 SHA-256, plus `state_from_digest` / `sha256_from_state` for resuming a hash from a recovered state. |
| `length_extension.py` | `extend()` forges one signature for a guessed key length; `forge_candidates()` sweeps a range of lengths. |
| `exploit_simple_sign.py` | End-to-end exploit for a `/getfile?filename=&signature=` service; forges a `../key.txt` traversal payload. |
| `test_sha256.py` | Validates the hash against `hashlib` and proves forged signatures verify against a real (hidden) secret. |

## Usage

Run the tests (no third-party packages needed):

```bash
python3 test_sha256.py
```

Print forged payloads offline (inspect them, or replay with your own client):

```bash
python3 exploit_simple_sign.py \
    --signature 2f809a4c69fcc0eb600c9119060baabfe9c657adc8e81776173f729fb756605f \
    --filename supersecret.rb --append ../key.txt
```

Run the full exploit against a live target (sweeps key lengths, prints the file on
the first signature that verifies):

```bash
python3 exploit_simple_sign.py \
    --base-url http://web:9292 \
    --signature 2f809a4c69fcc0eb600c9119060baabfe9c657adc8e81776173f729fb756605f
```

As a library:

```python
from length_extension import extend

forgery = extend(
    original_signature="2f80...605f",
    original_message=b"supersecret.rb",
    append=b"../key.txt",
    key_length=16,            # guessed secret length
)
print(forgery.forged_message)     # filename bytes to send (URL-encode them)
print(forgery.forged_signature)   # matching signature
```

## Scope

This is defensive/educational tooling for authorized testing (CTFs, lab exercises,
demonstrating why hash-based MACs must use HMAC). Use it only against systems you
are permitted to test.
