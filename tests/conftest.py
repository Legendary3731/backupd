"""Environnement de test : dossiers temporaires, clés et client signé."""

import json
import os
import queue
import secrets
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

import pytest

ROOT = Path(__file__).resolve().parents[1]
APP_DIR = ROOT / "opt" / "backupd"

# Les modules lisent leurs dossiers à l'import : on les place avant.
_TMP = Path(tempfile.mkdtemp(prefix="backupd-tests-"))
for name in ("config", "state", "nonces", "log", "dump"):
    (_TMP / name).mkdir()
os.environ["BACKUPD_CONFIG_DIR"] = str(_TMP / "config")
os.environ["BACKUPD_STATE_DIR"] = str(_TMP / "state")
os.environ["BACKUPD_NONCE_DIR"] = str(_TMP / "nonces")
os.environ["BACKUPD_LOG_DIR"] = str(_TMP / "log")
os.environ["BACKUPD_DUMP_DIR"] = str(_TMP / "dump")
os.environ["BACKUPD_SCHEDULER"] = "0"
sys.path.insert(0, str(APP_DIR))

import main  # noqa: E402
import worker  # noqa: E402
import security  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

KEYS = {"2001": "backup_" + "a" * 64, "2002": "backup_" + "b" * 64}


def write_config(allowed_networks=None, cooldown=60):
    config = {
        "defaults": {
            "max_backups": 3,
            "total_backups_size": 0,
            "cooldown": cooldown,
            "allowed_networks": allowed_networks or [],
        },
        "overrides": {},
    }
    Path(security.CONFIG_FILE).write_text(json.dumps(config))


@pytest.fixture(autouse=True)
def environment():
    Path(security.KEYS_FILE).write_text(
        json.dumps({k: {"key": v, "generated_at": "2026-12-04 08:00:00"} for k, v in KEYS.items()})
    )
    write_config()
    for path in (_TMP / "nonces").rglob("*"):
        if path.is_file():
            path.unlink()
    for path in (_TMP / "dump").iterdir():
        path.unlink()
    for path in (_TMP / "state").iterdir():
        path.unlink()
    main.LAST_ACTION.clear()
    main.TRUSTED_PROXIES = []
    worker.BUSY.clear()
    while True:
        try:
            worker.job_queue.get_nowait()
        except queue.Empty:
            break
    yield


def signed_headers(method, url, body=b"", key_id="2001", secret=None, timestamp=None, nonce=None):
    """En-têtes d'une requête signée selon le protocole du README."""
    parts = urlsplit(url)
    timestamp = str(int(time.time()) if timestamp is None else timestamp)
    nonce = nonce or secrets.token_hex(16)
    secret = secret if secret is not None else KEYS[key_id]
    canonical = security.canonical_request(
        key_id, method, parts.path, parts.query, timestamp, nonce, body
    )
    return {
        "X-Key-Id": key_id,
        "X-Timestamp": timestamp,
        "X-Nonce": nonce,
        "X-Signature": security.sign(secret, canonical),
    }


@pytest.fixture
def client():
    return TestClient(main.app, client=("10.0.0.5", 50000))


@pytest.fixture
def dump_dir():
    return _TMP / "dump"
