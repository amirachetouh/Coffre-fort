import json
import tempfile
import unittest
from pathlib import Path

import storage
from crypto.hashing import SIGNATURES

TEXT = "Données secrètes : été 2027 ! " * 20
PWD = "motdepasse-solide"


class VaultTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "c.json"

    def tearDown(self):
        self.tmp.cleanup()

    def make(self, algo="aes", sig="aucune", name="c"):
        storage.create(name, PWD, TEXT, algo, sig, self.path)

    def test_all_combinations(self):
        for algo in storage.ALGOS:
            for sig in SIGNATURES:
                name = f"{algo}-{sig}"
                self.make(algo, sig, name)
                self.assertEqual(storage.open_vault(name, PWD, self.path), TEXT, name)

    def test_wrong_password(self):
        self.make()
        with self.assertRaises(ValueError):
            storage.open_vault("c", "mauvais-mot", self.path)

    def test_tampering_detected(self):
        for field, value in [("ciphertext", "AAAA"), ("algo", "caesar"), ("signature_method", "aucune")]:
            self.path.unlink(missing_ok=True)
            self.make(sig="rsa")
            data = storage.load(self.path)
            data["c"][field] = value
            storage.save(data, self.path)
            with self.assertRaises(ValueError):
                storage.open_vault("c", PWD, self.path)

    def test_no_overwrite_and_corrupt_file_kept(self):
        self.make()
        with self.assertRaises(ValueError):
            self.make()
        self.path.write_text("{abîmé", encoding="utf-8")
        with self.assertRaises(ValueError):
            self.make(name="d")
        self.assertEqual(self.path.read_text(encoding="utf-8"), "{abîmé")


if __name__ == "__main__":
    unittest.main()
