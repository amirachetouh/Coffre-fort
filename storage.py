"""Logique des coffres, indépendante de l'interface."""
import json
import os
import tempfile
from pathlib import Path

from cryptography.exceptions import InvalidTag

from crypto import basic_algos, hashing, keygen, strong_algos as strong

VAULT_FILE = Path(__file__).with_name("coffres.json")
ALGOS = ["aes", "rsa", "elgamal", "caesar", "vigenere"]
MIN_PASSWORD = 8


def load(path=VAULT_FILE):
    if not Path(path).exists():
        return {}
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise ValueError(f"Fichier {path} illisible : il n'a pas été modifié.")


def save(data, path=VAULT_FILE):
    """Écriture atomique : le fichier n'est jamais laissé à moitié écrit."""
    fd, tmp = tempfile.mkstemp(dir=Path(path).parent, suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, path)


def _signed_data(name, algo, method, ciphertext):
    return json.dumps([name, algo, method, ciphertext]).encode()


def _aad(name, entry):
    public = {k: v for k, v in entry.items() if k != "secret"}
    return json.dumps([name, public], sort_keys=True).encode()


def create(name, password, text, algo, method, path=VAULT_FILE, overwrite=False):
    if not name or not text:
        raise ValueError("Nom et donnée obligatoires.")
    if len(password) < MIN_PASSWORD:
        raise ValueError(f"Mot de passe : {MIN_PASSWORD} caractères minimum.")
    data = load(path)
    if name in data and not overwrite:
        raise ValueError("Un coffre porte déjà ce nom.")
    raw = text.encode()
    if algo == "caesar":
        key = keygen.caesar_key()
        ciphertext = basic_algos.caesar(text, key)
    elif algo == "vigenere":
        key = keygen.vigenere_key()
        ciphertext = basic_algos.vigenere(text, key)
    elif algo == "aes":
        k = keygen.aes_key()
        key, ciphertext = strong.b64(k), strong.aes_encrypt(raw, k)
    elif algo == "rsa":
        priv = strong.rsa_generate()
        key, ciphertext = strong.private_pem(priv), strong.rsa_encrypt(raw, priv.public_key())
    elif algo == "elgamal":
        key, y = strong.elgamal_generate()
        ciphertext = strong.elgamal_encrypt(raw, y)
    else:
        raise ValueError("Algorithme non supporté.")

    salt = os.urandom(16)
    master = hashing.derive_key(password, salt)
    signature, public = hashing.sign(method, _signed_data(name, algo, method, ciphertext), master)
    entry = {
        "algo": algo,
        "salt": strong.b64(salt),
        "ciphertext": ciphertext,
        "signature_method": method,
        "signature": signature,
        "public_key": public,
    }
    entry["secret"] = strong.aes_encrypt(json.dumps(key).encode(), master, _aad(name, entry))
    data[name] = entry
    save(data, path)


def open_vault(name, password, path=VAULT_FILE):
    data = load(path)
    if name not in data:
        raise ValueError("Coffre introuvable.")
    e = data[name]
    master = hashing.derive_key(password, strong.unb64(e["salt"]))
    try:
        key = json.loads(strong.aes_decrypt(e["secret"], master, _aad(name, e)))
    except InvalidTag:
        raise ValueError("Mot de passe incorrect ou coffre altéré.")
    algo, ct = e["algo"], e["ciphertext"]
    hashing.verify(e["signature_method"], _signed_data(name, algo, e["signature_method"], ct),
                   e["signature"], e["public_key"], master)
    if algo == "caesar":
        return basic_algos.caesar(ct, key, decrypt=True)
    if algo == "vigenere":
        return basic_algos.vigenere(ct, key, decrypt=True)
    if algo == "aes":
        return strong.aes_decrypt(ct, strong.unb64(key)).decode()
    if algo == "rsa":
        return strong.rsa_decrypt(ct, strong.load_private(key)).decode()
    return strong.elgamal_decrypt(ct, key).decode()


def delete(name, password, path=VAULT_FILE):
    open_vault(name, password, path)  # exige le bon mot de passe
    data = load(path)
    del data[name]
    save(data, path)


def analyze(algo, method):
    if algo in ("caesar", "vigenere"):
        return "🚨 Chiffrement faible : cassable sans la clé, même signé."
    if method == "aucune":
        return "✅ Chiffrement fort. L'altération est détectée à l'ouverture avec le mot de passe."
    return "✅ Chiffrement fort, avec signature vérifiée à l'ouverture."
