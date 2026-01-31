import os
import hashlib
from dataclasses import dataclass
from typing import List

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

# --- Parameters (safe defaults) ---
SALT_LEN = 16  # bytes
NONCE_LEN = 12  # bytes (GCM standard)
KEY_LEN = 32  # bytes (AES-256)
SCRYPT_N = 2 ** 15
SCRYPT_R = 8
SCRYPT_P = 1


def _derive_key(password: str, salt: bytes) -> bytes:
    if not isinstance(password, str) or not password:
        raise ValueError("Password must be a non-empty string.")
    kdf = Scrypt(
        salt=salt,
        length=KEY_LEN,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
    )
    return kdf.derive(password.encode("utf-8"))


def _key_dependent_permutation(key: bytes) -> List[int]:
    """
    Deterministic, key-dependent permutation of [0..255].
    Not a cipher by itself; used as an extra keyed scrambling layer.
    """
    seed = hashlib.sha256(key).digest()
    arr = list(range(256))
    j = 0
    for i in range(256):
        j = (j + arr[i] + seed[i % len(seed)]) & 0xFF
        arr[i], arr[j] = arr[j], arr[i]
    return arr


def _invert_permutation(perm: List[int]) -> List[int]:
    inv = [0] * 256
    for i, v in enumerate(perm):
        inv[v] = i
    return inv


def _permute_bytes(data: bytes, perm: List[int]) -> bytes:
    return bytes(perm[b] for b in data)


def encrypt_to_hex(plaintext: str, password: str) -> str:
    if not isinstance(plaintext, str):
        raise ValueError("Plaintext must be a string.")
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)

    key = _derive_key(password, salt)

    # Your idea (mode 1): keyed permutation on bytes
    perm = _key_dependent_permutation(key)
    pt_bytes = plaintext.encode("utf-8")
    scrambled = _permute_bytes(pt_bytes, perm)

    aesgcm = AESGCM(key)
    ct_and_tag = aesgcm.encrypt(nonce, scrambled, associated_data=None)

    package = salt + nonce + ct_and_tag
    return package.hex().upper()


def decrypt_from_hex(hex_string: str, password: str) -> str:
    if not isinstance(hex_string, str) or not hex_string.strip():
        raise ValueError("Invalid input.")
    # allow pasted hex with whitespace/newlines
    hex_string = "".join(hex_string.split())

    try:
        package = bytes.fromhex(hex_string)
    except ValueError:
        raise ValueError("Decryption failed: wrong key or corrupted data.")

    if len(package) < (SALT_LEN + NONCE_LEN + 16):
        raise ValueError("Decryption failed: wrong key or corrupted data.")

    salt = package[:SALT_LEN]
    nonce = package[SALT_LEN:SALT_LEN + NONCE_LEN]
    ct_and_tag = package[SALT_LEN + NONCE_LEN:]

    key = _derive_key(password, salt)
    aesgcm = AESGCM(key)

    try:
        scrambled = aesgcm.decrypt(nonce, ct_and_tag, associated_data=None)
    except Exception:
        raise ValueError("Decryption failed: wrong key or corrupted data.")

    # Reverse your permutation layer
    perm = _key_dependent_permutation(key)
    inv = _invert_permutation(perm)
    pt_bytes = _permute_bytes(scrambled, inv)

    try:
        return pt_bytes.decode("utf-8")
    except UnicodeDecodeError:
        # Shouldn't happen unless data/key mismatch; keep generic error
        raise ValueError("Decryption failed: wrong key or corrupted data.")
