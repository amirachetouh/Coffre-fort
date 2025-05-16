"""Dérivation de clé depuis le mot de passe et signatures."""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, padding, rsa
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .strong_algos import b64, unb64

SIGNATURES = ["aucune", "rsa", "dsa", "hmac-sha256"]


def derive_key(password, salt):
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password.encode())


def _pss():
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)


def _public_pem(key):
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


def sign(method, data, mac_key):
    """Retourne (signature, clé publique ou None). Les erreurs ne sont jamais enregistrées."""
    if method == "aucune":
        return None, None
    if method == "hmac-sha256":
        h = hmac.HMAC(mac_key, hashes.SHA256())
        h.update(data)
        return b64(h.finalize()), None
    if method == "rsa":
        key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        return b64(key.sign(data, _pss(), hashes.SHA256())), _public_pem(key)
    if method == "dsa":
        key = dsa.generate_private_key(key_size=3072)
        return b64(key.sign(data, hashes.SHA256())), _public_pem(key)
    raise ValueError("Méthode de signature inconnue.")


def verify(method, data, signature, public_pem, mac_key):
    if method == "aucune":
        return
    try:
        if method == "hmac-sha256":
            h = hmac.HMAC(mac_key, hashes.SHA256())
            h.update(data)
            h.verify(unb64(signature))
            return
        public = serialization.load_pem_public_key(public_pem.encode())
        if method == "rsa":
            public.verify(unb64(signature), data, _pss(), hashes.SHA256())
        else:
            public.verify(unb64(signature), data, hashes.SHA256())
    except InvalidSignature:
        raise ValueError("Signature invalide : contenu modifié.")
