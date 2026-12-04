"""Authentification des requêtes : clés, signature HMAC, rejeu, horodatage.

Protocole (détail dans le README, section « Authentification ») : le client
envoie l'identifiant de sa clé, jamais la clé elle-même, et signe la requête
entière (méthode, chemin, paramètres, horodatage, nonce, empreinte du corps).
"""

import hashlib
import hmac
import json
import os
import re
import time

CONFIG_DIR = os.environ.get("BACKUPD_CONFIG_DIR", "/opt/backupd/config")
KEYS_FILE = f"{CONFIG_DIR}/keys.json"
CONFIG_FILE = f"{CONFIG_DIR}/config.json"
NONCE_DIR = os.environ.get("BACKUPD_NONCE_DIR", "/var/lib/backupd/nonces")

SIGNATURE_SCHEME = "BACKUPD-HMAC-SHA256"

# Écart toléré entre l'horloge du client et celle du serveur, en secondes.
TIMESTAMP_WINDOW = 60
# Une requête est acceptée tant que son horodatage est dans la fenêtre, soit
# jusqu'à 2 × TIMESTAMP_WINDOW après sa première présentation : ses nonces sont
# gardés au moins aussi longtemps.
NONCE_TTL = 2 * TIMESTAMP_WINDOW

KEY_ID_RE = re.compile(r"[0-9]{1,9}")
TIMESTAMP_RE = re.compile(r"[0-9]{1,12}")
NONCE_RE = re.compile(r"[A-Za-z0-9_-]{16,64}")
SIGNATURE_RE = re.compile(r"[0-9a-f]{64}")


# ---------- LOADERS ----------


def load_keys():
    with open(KEYS_FILE) as f:
        return json.load(f)


def load_config():
    with open(CONFIG_FILE) as f:
        return json.load(f)


# ---------- KEYS ----------


def get_secret(key_id: str):
    """Clé secrète de `key_id` (le VMID), ou None si elle n'existe pas."""
    if not key_id or not KEY_ID_RE.fullmatch(key_id):
        return None
    entry = load_keys().get(key_id)
    if not isinstance(entry, dict) or not entry.get("key"):
        return None
    return entry["key"]


# ---------- POLICY ----------


def build_policy(vmid: int):
    cfg = load_config()

    policy = cfg.get("defaults", {}).copy()

    overrides = cfg.get("overrides", {})
    if str(vmid) in overrides:
        policy.update(overrides[str(vmid)])

    policy["vmid"] = vmid
    return policy


# ---------- HMAC ----------


def body_digest(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def canonical_request(
    key_id: str,
    method: str,
    path: str,
    query: str,
    timestamp: str,
    nonce: str,
    body: bytes,
) -> str:
    """Chaîne signée : une ligne par élément, dans cet ordre, sans retour final.

    `query` est la chaîne de paramètres telle qu'envoyée (sans le `?`), vide
    s'il n'y en a pas ; `body` est le corps brut, vide compris.
    """
    return "\n".join(
        [
            SIGNATURE_SCHEME,
            key_id,
            method.upper(),
            path,
            query,
            timestamp,
            nonce,
            body_digest(body),
        ]
    )


def sign(secret: str, canonical: str) -> str:
    return hmac.new(secret.encode(), canonical.encode(), hashlib.sha256).hexdigest()


def verify_signature(secret: str, canonical: str, signature: str) -> bool:
    if not signature or not SIGNATURE_RE.fullmatch(signature):
        return False
    return hmac.compare_digest(sign(secret, canonical), signature)


# ---------- FILE CHECK ----------


BACKUP_RE = re.compile(
    r"^vzdump-(lxc|qemu)-\d{1,6}-\d{4}_\d{2}_\d{2}-\d{2}_\d{2}_\d{2}\.(tar\.zst|vma\.zst)$"
)


def validate_bid(file: str, vmid: int) -> bool:
    if not BACKUP_RE.fullmatch(file):
        return False
    if f"-{vmid}-" not in file:
        return False
    return True


# ---------- REPLAY / TIME ----------


def parse_timestamp(value: str):
    """Horodatage Unix (secondes) du client, ou None s'il est mal formé."""
    if not value or not TIMESTAMP_RE.fullmatch(value):
        return None
    return int(value)


def check_timestamp(ts) -> bool:
    if ts is None:
        return False
    return abs(time.time() - ts) <= TIMESTAMP_WINDOW


def valid_nonce(nonce: str) -> bool:
    return bool(nonce) and NONCE_RE.fullmatch(nonce) is not None


def _purge_nonces(directory: str, now: float):
    for entry in os.scandir(directory):
        try:
            if now - entry.stat().st_mtime > NONCE_TTL:
                os.unlink(entry.path)
        except FileNotFoundError:
            pass


def consume_nonce(key_id: str, nonce: str) -> bool:
    """Enregistre le nonce de `key_id` ; False s'il a déjà servi.

    À n'appeler qu'une fois la signature vérifiée : un tiers ne peut pas
    épuiser les nonces d'une clé. La création exclusive du fichier rend le
    contrôle sûr entre requêtes simultanées.
    """
    if not valid_nonce(nonce):
        return False

    directory = os.path.join(NONCE_DIR, key_id)
    os.makedirs(directory, mode=0o700, exist_ok=True)
    _purge_nonces(directory, time.time())

    try:
        fd = os.open(os.path.join(directory, nonce), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        return False
    os.close(fd)
    return True
