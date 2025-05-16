"""AES-256-GCM, RSA-3072 (hybride OAEP) et ElGamal (hybride, groupe 3072 bits)."""
import base64
import os
import secrets

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .group import G, P, Q


def b64(data):
    return base64.b64encode(data).decode()


def unb64(text):
    return base64.b64decode(text)


def aes_encrypt(data, key, aad=b""):
    nonce = os.urandom(12)
    return b64(nonce + AESGCM(key).encrypt(nonce, data, aad))


def aes_decrypt(token, key, aad=b""):
    raw = unb64(token)
    return AESGCM(key).decrypt(raw[:12], raw[12:], aad)


def _oaep():
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def rsa_generate():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def private_pem(key):
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


def load_private(pem):
    return serialization.load_pem_private_key(pem.encode(), password=None)


def rsa_encrypt(data, public_key):
    session = AESGCM.generate_key(256)
    return b64(public_key.encrypt(session, _oaep())) + ":" + aes_encrypt(data, session)


def rsa_decrypt(token, private_key):
    wrapped, body = token.split(":")
    return aes_decrypt(body, private_key.decrypt(unb64(wrapped), _oaep()))


def _kdf(shared):
    raw = shared.to_bytes(384, "big")
    return HKDF(hashes.SHA256(), 32, None, b"elgamal").derive(raw)


def elgamal_generate():
    x = secrets.randbelow(Q - 1) + 1
    return x, pow(G, x, P)


def elgamal_encrypt(data, y):
    k = secrets.randbelow(Q - 1) + 1
    return format(pow(G, k, P), "x") + ":" + aes_encrypt(data, _kdf(pow(y, k, P)))


def elgamal_decrypt(token, x):
    c1, body = token.split(":")
    c1 = int(c1, 16)
    if not 1 < c1 < P - 1:
        raise ValueError("Chiffré ElGamal invalide.")
    return aes_decrypt(body, _kdf(pow(c1, x, P)))
