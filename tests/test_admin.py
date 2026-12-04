"""API d'administration : clé admin:<nom>, périmètre de VMID, quotas."""

import json
from pathlib import Path

import pytest
import security
import state
import worker
from conftest import KEYS, signed_headers, write_config

ADMIN_ID = "admin:provern"
ADMIN_SECRET = "backup_admin_" + "c" * 64
FILE = "vzdump-lxc-2001-2026_12_04-08_00_00.tar.zst"


def write_admin(**entry):
    data = {
        "provern": {
            "key": ADMIN_SECRET,
            "allowed_networks": ["10.0.0.0/24"],
            "vmids": ["200-201", "2000-2999"],
            **entry,
        }
    }
    Path(security.ADMIN_KEYS_FILE).write_text(json.dumps(data))


@pytest.fixture(autouse=True)
def admin_keys():
    write_admin()
    yield
    Path(security.ADMIN_KEYS_FILE).unlink(missing_ok=True)


def call(client, method, url, body=b"", key_id=ADMIN_ID, secret=ADMIN_SECRET, **kw):
    headers = signed_headers(method, url, body=body, key_id=key_id, secret=secret)
    if body:
        headers["Content-Type"] = "application/json"
    return client.request(method, url, headers=headers, content=body or None, **kw)


def test_whoami(client):
    r = call(client, "GET", "/admin/whoami")
    assert r.status_code == 200
    assert r.json() == {"key": ADMIN_ID, "vmids": ["200-201", "2000-2999"]}


def test_cle_admin_inconnue(client):
    r = call(client, "GET", "/admin/whoami", key_id="admin:autre")
    assert r.json()["detail"] == "invalid key"


def test_mauvaise_signature_admin(client):
    r = call(client, "GET", "/admin/whoami", secret="backup_autre")
    assert r.json()["detail"] == "signature"


def test_cle_de_vm_refusee_sur_ladmin(client):
    r = call(client, "GET", "/admin/whoami", key_id="2001", secret=KEYS["2001"])
    assert r.json()["detail"] == "invalid key"


def test_cle_admin_refusee_sur_les_routes_des_vm(client):
    r = call(client, "GET", "/backups/status")
    assert r.json()["detail"] == "invalid key"


def test_reseau_de_la_cle_admin(client):
    write_admin(allowed_networks=["172.1.20.125/32"])
    assert call(client, "GET", "/admin/whoami").json()["detail"] == "network restricted"


def test_plages_mal_formees_refusees(client):
    write_admin(vmids=["2000-1000"])
    assert call(client, "GET", "/admin/whoami").json()["detail"] == "invalid key"


def test_sans_plages_aucune_vm(client):
    write_admin(vmids=[])
    r = call(client, "GET", "/admin/vms/2001/backups/status")
    assert r.status_code == 403
    assert r.json()["detail"] == "vmid not allowed"


@pytest.mark.parametrize("vmid", [100, 202, 1999, 3000])
def test_vm_hors_perimetre(client, vmid):
    r = call(client, "GET", f"/admin/vms/{vmid}/backups/status")
    assert r.status_code == 403
    assert r.json()["detail"] == "vmid not allowed"


def test_rejeu_admin(client):
    headers = signed_headers("GET", "/admin/whoami", key_id=ADMIN_ID, secret=ADMIN_SECRET)
    assert client.get("/admin/whoami", headers=headers).status_code == 200
    assert client.get("/admin/whoami", headers=headers).json()["detail"] == "replay"


def test_liste_et_etat(client, dump_dir):
    (dump_dir / FILE).write_bytes(b"x" * 10)
    r = call(client, "GET", "/admin/vms/2001/backups")
    assert r.status_code == 200
    assert [b["file"] for b in r.json()["backups"]] == [FILE]

    state.save(2001, {"backups": [], "jobs": {"last": {"action": "create", "status": "error"}}})
    r = call(client, "GET", "/admin/vms/2001/backups/status")
    assert r.json()["last"]["status"] == "error"


def test_creation_sans_cooldown_mais_une_a_la_fois(client):
    r = call(client, "POST", "/admin/vms/2001/backups")
    assert r.status_code == 200
    assert worker.job_queue.get_nowait() == {"vmid": 2001, "action": "create"}

    # Job encore en file : refusé (409), pas par le cooldown (429).
    r = call(client, "POST", "/admin/vms/2001/backups")
    assert r.status_code == 409
    assert r.json()["detail"]["error"] == "job_in_progress"

    # Une autre VM n'est pas bloquée.
    assert call(client, "POST", "/admin/vms/2002/backups").status_code == 200


def test_creation_puis_fin_du_job(client, monkeypatch):
    monkeypatch.setattr(worker, "process_job", lambda job: None)
    assert call(client, "POST", "/admin/vms/2001/backups").status_code == 200
    job = worker.job_queue.get_nowait()
    # Fin du job : la VM est libérée.
    worker.BUSY.discard(job["vmid"])
    assert call(client, "POST", "/admin/vms/2001/backups").status_code == 200


def test_quota_applique_a_ladmin(client):
    write_config()
    state.save(2001, {"backups": [{"file": f"f{i}", "date": i, "size": 1} for i in range(3)]})
    r = call(client, "POST", "/admin/vms/2001/backups")
    assert r.status_code == 409
    assert r.json()["detail"]["error"] == "quota_backups"


def test_suppression_et_restauration(client):
    url = f"/admin/vms/2001/backups/{FILE}"
    assert call(client, "DELETE", url).status_code == 200
    assert worker.job_queue.get_nowait()["action"] == "delete"
    worker.BUSY.clear()

    r = call(client, "POST", url + "/restore")
    assert r.status_code == 200
    job = worker.job_queue.get_nowait()
    assert job == {"vmid": 2001, "action": "restore", "backup_id": FILE}


def test_purge(client):
    assert call(client, "DELETE", "/admin/vms/2001/backups").status_code == 200
    assert worker.job_queue.get_nowait() == {"vmid": 2001, "action": "purge"}
    # Un job à la fois, purge comprise.
    r = call(client, "DELETE", "/admin/vms/2001/backups")
    assert r.status_code == 409 and r.json()["detail"]["error"] == "job_in_progress"
    worker.BUSY.clear()
    # Hors périmètre de la clé.
    assert call(client, "DELETE", "/admin/vms/1500/backups").status_code == 403


def test_fichier_dune_autre_vm(client):
    url = "/admin/vms/2001/backups/vzdump-lxc-2002-2026_12_04-08_00_00.tar.zst"
    assert call(client, "DELETE", url).status_code == 400


def test_politique_lecture_et_ecriture(client):
    r = call(client, "GET", "/admin/vms/2001/policy")
    body = r.json()
    assert body["effective"] == {"max_backups": 3, "total_backups_size": 0, "cooldown": 60, "schedule": "none"}
    assert body["override"] == {} and body["schedule"]["next"] is None

    body = json.dumps({"max_backups": 5, "total_backups_size": 2048}).encode()
    r = call(client, "PUT", "/admin/vms/2001/policy", body=body)
    assert r.status_code == 200
    assert r.json()["effective"]["max_backups"] == 5
    assert r.json()["override"] == {"max_backups": 5, "total_backups_size": 2048}
    assert security.build_policy(2001)["max_backups"] == 5
    # La configuration par défaut et le réseau ne bougent pas.
    cfg = security.load_config()
    assert cfg["defaults"]["max_backups"] == 3
    assert security.build_policy(2001)["allowed_networks"] == []

    body = json.dumps({"max_backups": None, "total_backups_size": None}).encode()
    r = call(client, "PUT", "/admin/vms/2001/policy", body=body)
    assert r.json()["override"] == {}
    assert "2001" not in security.load_config()["overrides"]


@pytest.mark.parametrize(
    "payload",
    [
        {"allowed_networks": ["0.0.0.0/0"]},
        {"max_backups": -1},
        {"max_backups": "3"},
        {"max_backups": True},
        {"cooldown": 1.5},
        {"schedule": "hourly"},
        {"schedule": 1},
        {},
        [],
    ],
)
def test_politique_refusee(client, payload):
    body = json.dumps(payload).encode()
    r = call(client, "PUT", "/admin/vms/2001/policy", body=body)
    assert r.status_code == 400
    assert "2001" not in security.load_config()["overrides"]


def test_corps_signe_sur_la_politique(client):
    body = json.dumps({"max_backups": 5}).encode()
    headers = signed_headers("PUT", "/admin/vms/2001/policy", body=body, key_id=ADMIN_ID, secret=ADMIN_SECRET)
    r = client.put("/admin/vms/2001/policy", headers=headers, content=json.dumps({"max_backups": 50}).encode())
    assert r.json()["detail"] == "signature"


def test_job_interrompu_libere_au_demarrage():
    state.save(2001, {"backups": [], "jobs": {"current": {"action": "create", "started": 1, "file": None}}})
    worker.recover_interrupted()
    jobs = state.load(2001)["jobs"]
    assert "current" not in jobs
    assert jobs["last"]["status"] == "interrupted"


def test_politique_rythme_par_vm(client):
    write_config()
    cfg = security.load_config()
    cfg["defaults"]["schedule"] = "daily"
    Path(security.CONFIG_FILE).write_text(json.dumps(cfg))

    r = call(client, "GET", "/admin/vms/2001/policy")
    assert r.json()["effective"]["schedule"] == "daily" and r.json()["schedule"]["next"]
    assert r.json()["schedule"]["default"] == "daily"

    body = json.dumps({"schedule": "none"}).encode()
    r = call(client, "PUT", "/admin/vms/2001/policy", body=body)
    assert r.json()["override"] == {"schedule": "none"}
    assert r.json()["schedule"]["next"] is None
    assert r.json()["schedule"]["default"] == "daily"

    body = json.dumps({"schedule": None}).encode()
    r = call(client, "PUT", "/admin/vms/2001/policy", body=body)
    assert r.json()["effective"]["schedule"] == "daily"
