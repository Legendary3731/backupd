import time

import main
import worker
import security
from conftest import KEYS, signed_headers, write_config


def get(client, url, **kw):
    return client.get(url, headers=signed_headers("GET", url, **kw))


def test_requete_signee_acceptee(client):
    r = get(client, "/backups/status")
    assert r.status_code == 200
    assert r.json() == {"job": None, "last": None, "backups": [], "last_scheduled": None}


def test_cle_jamais_transmise():
    headers = signed_headers("GET", "/backups/status")
    assert KEYS["2001"] not in "".join(headers.values())


def test_sans_identifiant(client):
    r = client.get("/backups/status")
    assert r.status_code == 403
    assert r.json()["detail"] == "missing key"


def test_identifiant_inconnu(client):
    headers = signed_headers("GET", "/backups/status")
    headers["X-Key-Id"] = "2999"
    assert client.get("/backups/status", headers=headers).json()["detail"] == "invalid key"


def test_identifiant_mal_forme(client):
    headers = signed_headers("GET", "/backups/status")
    headers["X-Key-Id"] = "../keys"
    assert client.get("/backups/status", headers=headers).json()["detail"] == "invalid key"


def test_mauvaise_cle(client):
    r = get(client, "/backups/status", secret="backup_autre")
    assert r.status_code == 403
    assert r.json()["detail"] == "signature"


def test_cle_dune_autre_vm(client):
    r = get(client, "/backups/status", key_id="2002", secret=KEYS["2001"])
    assert r.json()["detail"] == "signature"


def test_chemin_signe(client):
    headers = signed_headers("GET", "/backups/status")
    assert client.get("/backups", headers=headers).json()["detail"] == "signature"


def test_methode_signee(client):
    headers = signed_headers("GET", "/backups")
    assert client.post("/backups", headers=headers).json()["detail"] == "signature"


def test_parametres_signes(client):
    headers = signed_headers("GET", "/backups?a=1")
    assert client.get("/backups?a=2", headers=headers).json()["detail"] == "signature"


def test_corps_signe(client):
    headers = signed_headers("POST", "/backups", body=b'{"a":1}')
    r = client.post("/backups", headers=headers, content=b'{"a":2}')
    assert r.json()["detail"] == "signature"


def test_horodatage_perime(client):
    ts = int(time.time()) - security.TIMESTAMP_WINDOW - 5
    assert get(client, "/backups/status", timestamp=ts).json()["detail"] == "timestamp"


def test_horodatage_futur(client):
    ts = int(time.time()) + security.TIMESTAMP_WINDOW + 5
    assert get(client, "/backups/status", timestamp=ts).json()["detail"] == "timestamp"


def test_horodatage_mal_forme(client):
    headers = signed_headers("GET", "/backups/status")
    headers["X-Timestamp"] = "1.5e9"
    assert client.get("/backups/status", headers=headers).json()["detail"] == "timestamp"


def test_rejeu_refuse(client):
    headers = signed_headers("GET", "/backups/status")
    assert client.get("/backups/status", headers=headers).status_code == 200
    r = client.get("/backups/status", headers=headers)
    assert r.status_code == 403
    assert r.json()["detail"] == "replay"


def test_nonce_non_consomme_par_une_fausse_signature(client):
    nonce = "n" * 32
    bad = get(client, "/backups/status", nonce=nonce, secret="backup_autre")
    assert bad.json()["detail"] == "signature"
    assert get(client, "/backups/status", nonce=nonce).status_code == 200


def test_nonces_separes_par_cle(client):
    nonce = "m" * 32
    assert get(client, "/backups/status", nonce=nonce).status_code == 200
    assert get(client, "/backups/status", key_id="2002", nonce=nonce).status_code == 200


def test_nonce_trop_court(client):
    assert get(client, "/backups/status", nonce="court").json()["detail"] == "replay"


def test_signature_mal_formee(client):
    headers = signed_headers("GET", "/backups/status")
    headers["X-Signature"] = headers["X-Signature"].upper()
    assert client.get("/backups/status", headers=headers).json()["detail"] == "signature"


def test_reseau_autorise(client):
    write_config(allowed_networks=["10.0.0.0/24"])
    assert get(client, "/backups/status").status_code == 200


def test_reseau_refuse(client):
    write_config(allowed_networks=["10.9.0.0/16"])
    assert get(client, "/backups/status").json()["detail"] == "network restricted"


def test_x_forwarded_for_ignore_sans_relais(client):
    write_config(allowed_networks=["10.9.0.0/16"])
    headers = signed_headers("GET", "/backups/status")
    headers["X-Forwarded-For"] = "10.9.0.1"
    assert client.get("/backups/status", headers=headers).json()["detail"] == "network restricted"


def test_x_forwarded_for_cru_depuis_un_relais(client):
    write_config(allowed_networks=["10.9.0.0/16"])
    main.TRUSTED_PROXIES = main._parse_networks("10.0.0.5/32")
    headers = signed_headers("GET", "/backups/status")
    headers["X-Forwarded-For"] = "1.2.3.4, 10.9.0.1"
    assert client.get("/backups/status", headers=headers).status_code == 200


def test_creation_mise_en_file_puis_cooldown(client):
    r = client.post("/backups", headers=signed_headers("POST", "/backups"))
    assert r.status_code == 200
    assert worker.job_queue.get_nowait() == {"vmid": 2001, "action": "create"}

    r = client.post("/backups", headers=signed_headers("POST", "/backups"))
    assert r.status_code == 429
    assert r.json()["detail"]["error"] == "cooldown"


def test_suppression_de_sa_sauvegarde(client):
    url = "/backups/vzdump-lxc-2001-2026_12_04-08_00_00.tar.zst"
    r = client.delete(url, headers=signed_headers("DELETE", url))
    assert r.status_code == 200
    job = worker.job_queue.get_nowait()
    assert job["action"] == "delete"
    assert job["backup_id"] == "vzdump-lxc-2001-2026_12_04-08_00_00.tar.zst"


def test_suppression_dune_autre_vm_refusee(client):
    url = "/backups/vzdump-lxc-2002-2026_12_04-08_00_00.tar.zst"
    assert client.delete(url, headers=signed_headers("DELETE", url)).status_code == 400


def test_restauration_mise_en_file(client):
    url = "/backups/vzdump-lxc-2001-2026_12_04-08_00_00.tar.zst/restore"
    r = client.post(url, headers=signed_headers("POST", url))
    assert r.status_code == 200
    assert worker.job_queue.get_nowait()["action"] == "restore"


def test_liste_limitee_a_la_vm(client, dump_dir):
    (dump_dir / "vzdump-lxc-2001-2026_12_04-08_00_00.tar.zst").write_bytes(b"x" * 10)
    (dump_dir / "vzdump-lxc-2002-2026_12_04-08_00_00.tar.zst").write_bytes(b"x")
    r = get(client, "/backups")
    assert r.status_code == 200
    files = [b["file"] for b in r.json()["backups"]]
    assert files == ["vzdump-lxc-2001-2026_12_04-08_00_00.tar.zst"]
