# 🔐 Coffre-Fort Numérique

Jeu pédagogique en Python (PyQt5) : dans le rôle d’Alice, on crée des coffres chiffrés et on compare les algorithmes.

## Installation et lancement

```bash
pip install -r requirements.txt
python main.py
```

Tests : `python -m unittest discover -s tests -t .`

## Structure

- `main.py` : menu principal
- `alice.py` : interface
- `storage.py` : logique et stockage des coffres
- `crypto/` : algorithmes, clés, signatures
- `tests/` : tests automatiques

## Sécurité

- La clé de chaque coffre est chiffrée (AES-256-GCM) avec une clé dérivée du mot de passe par scrypt et un sel aléatoire.
- AES-256-GCM, RSA-3072 OAEP et ElGamal 3072 bits (groupe RFC 3526). RSA et ElGamal chiffrent une clé AES, donc la taille du texte n’est pas limitée par eux.
- Signatures RSA-PSS, DSA ou HMAC-SHA256, vérifiées à l’ouverture. Les métadonnées du coffre sont authentifiées.

## Limites

- César et Vigenère restent cassables à partir du seul texte chiffré ; ils servent à la comparaison.
- La clé privée de signature n’est pas conservée : la signature contrôle l’intégrité mais ne prouve pas l’identité de l’auteur.
- Un mot de passe faible reste attaquable, et le fichier peut être supprimé ou remplacé par une ancienne version.
- Projet éducatif, non audité.

## Ancienne version

Les coffres sont désormais dans `coffres.json`. L’ancien `coffresalices.json` n’est pas relu.
