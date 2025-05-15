import secrets
import string


def caesar_key():
    return secrets.randbelow(25) + 1


def vigenere_key(length=12):
    return "".join(secrets.choice(string.ascii_uppercase) for _ in range(length))


def aes_key():
    return secrets.token_bytes(32)
