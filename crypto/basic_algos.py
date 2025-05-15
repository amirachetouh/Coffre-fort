"""Chiffrements classiques (pédagogiques, cassables). Seules les lettres A-Z sont décalées."""
import string


def _shift(char, k):
    for alphabet in (string.ascii_uppercase, string.ascii_lowercase):
        if char in alphabet:
            return alphabet[(alphabet.index(char) + k) % 26]
    return char


def caesar(text, key, decrypt=False):
    k = -int(key) if decrypt else int(key)
    return "".join(_shift(c, k) for c in text)


def vigenere(text, key, decrypt=False):
    shifts = [string.ascii_uppercase.index(c) for c in key.upper()]
    out, i = [], 0
    for c in text:
        if c in string.ascii_letters:
            k = shifts[i % len(shifts)]
            out.append(_shift(c, -k if decrypt else k))
            i += 1
        else:
            out.append(c)
    return "".join(out)
