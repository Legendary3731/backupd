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
ADMIN_KEYS_FILE = f"{CONFIG_DIR}/admin_keys.json"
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
ADMIN_KEY_ID_RE = re.compile(r"admin:[a-z][a-z0-9_-]{1,31}")
VMID_RANGE_RE = re.compile(r"([0-9]{1,9})(?:-([0-9]{1,9}))?")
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


def is_admin_key_id(key_id: str) -> bool:
    return bool(key_id) and ADMIN_KEY_ID_RE.fullmatch(key_id) is not None


def parse_vmid_ranges(items) -> list:
    """["200-201", "2000-2999", "1000"] -> [(200, 201), (2000, 2999), (1000, 1000)].

    Une entrée mal formée lève ValueError : une clé d'administration mal
    configurée est refusée plutôt qu'élargie.
    """
    ranges = []
    for item in items or []:
        m = VMID_RANGE_RE.fullmatch(str(item).strip())
        if not m:
            raise ValueError(f"plage de VMID invalide : {item!r}")
        low = int(m.group(1))
        high = int(m.group(2) or m.group(1))
        if low > high:
            raise ValueError(f"plage de VMID inversée : {item!r}")
        ranges.append((low, high))
    return ranges


def get_admin(key_id: str):
    """Clé d'administration `admin:<nom>` : secret, réseaux et VMID permis.

    Fichier admin_keys.json : {"provern": {"key": "...",
    "allowed_networks": ["172.1.20.125/32"], "vmids": ["2000-2999"]}}.
    Sans `vmids`, la clé ne donne accès à aucune VM. None si inconnue.
    """
    if not is_admin_key_id(key_id):
        return None
    try:
        with open(ADMIN_KEYS_FILE) as f:
            keys = json.load(f)
    except FileNotFoundError:
        return None
    entry = keys.get(key_id.split(":", 1)[1])
    if not isinstance(entry, dict) or not entry.get("key"):
        return None
    try:
        vmids = parse_vmid_ranges(entry.get("vmids"))
    except ValueError:
        return None
    return {
        "name": key_id,
        "key": entry["key"],
        "allowed_networks": entry.get("allowed_networks", []),
        "vmids": vmids,
    }


def admin_allows(admin: dict, vmid: int) -> bool:
    return any(low <= vmid <= high for low, high in admin["vmids"])


# ---------- OVERRIDES ----------

# Réglages d'une VM modifiables par l'API d'administration. allowed_networks
# n'en fait pas partie : c'est un réglage de sécurité, posé sur le nœud.
POLICY_FIELDS = ("max_backups", "total_backups_size", "cooldown")


def set_override(vmid: int, changes: dict) -> dict:
    """Applique `changes` aux réglages propres de la VM (None retire le
    réglage) et renvoie les réglages propres qui restent. Écriture atomique."""
    cfg = load_config()
    overrides = cfg.setdefault("overrides", {})
    current = dict(overrides.get(str(vmid), {}))
    for field, value in changes.items():
        if value is None:
            current.pop(field, None)
        else:
            current[field] = value
    if current:
        overrides[str(vmid)] = current
    else:
        overrides.pop(str(vmid), None)

    tmp = f"{CONFIG_FILE}.tmp"
    fd = os.open(tmp, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f, indent=2)
    os.replace(tmp, CONFIG_FILE)
    return current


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

    # « admin:x » -> « admin_x » : un nom de dossier sans « : ».
    directory = os.path.join(NONCE_DIR, key_id.replace(":", "_"))
    os.makedirs(directory, mode=0o700, exist_ok=True)
    _purge_nonces(directory, time.time())

    try:
        fd = os.open(os.path.join(directory, nonce), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        return False
    os.close(fd)
    return True
