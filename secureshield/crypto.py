"""Cryptographic primitives for SecureShield. Uses ChaCha20-Poly1305 AEAD."""
import base64, hashlib, hmac, os
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


def derive_keys(master_key: bytes) -> tuple[bytes, bytes]:
    if len(master_key) < 32:
        raise ValueError('MASTER_KEY must contain at least 32 bytes')
    # Domain-separated HKDF-SHA256 derivation.
    prk = hmac.new(b'SecureShield-HKDF-v1', master_key, hashlib.sha256).digest()
    enc = hmac.new(prk, b'encryption-key\x01', hashlib.sha256).digest()
    mac = hmac.new(prk, b'authentication-key\x01', hashlib.sha256).digest()
    return enc, mac


def encrypt(plaintext: bytes, key: bytes, aad: bytes = b'') -> tuple[bytes, bytes]:
    if len(key) != 32:
        raise ValueError('ChaCha20-Poly1305 key must be 32 bytes')
    nonce = os.urandom(12)
    ciphertext = ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)
    return nonce, ciphertext


def decrypt(nonce: bytes, ciphertext: bytes, key: bytes, aad: bytes = b'') -> bytes:
    if len(nonce) != 12:
        raise ValueError('Nonce must be 12 bytes')
    return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, aad)


def hmac_tag(data: bytes, mac_key: bytes) -> bytes:
    return hmac.new(mac_key, data, hashlib.sha256).digest()


def verify_hmac(data: bytes, tag: bytes, mac_key: bytes) -> bool:
    return hmac.compare_digest(hmac_tag(data, mac_key), tag)


def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode('ascii')


def b64d(data: str) -> bytes:
    return base64.urlsafe_b64decode(data.encode('ascii'))
