"""Worker : API Proxmox simulée, résultat du job gardé dans l'état."""

import pytest
import state
import worker
from pve import Pve, PveError

BID = "vzdump-lxc-2001-2026_12_04-08_00_00.tar.zst"
CONFIG = "arch: amd64\nrootfs: local-lvm:vm-2001-disk-0,size=8G\n\n[avant]\nrootfs: autre:vm-2001-disk-0\n"


class FakePve:
    """Faux Proxmox : invités visibles par le token, stockage de sauvegarde =
    dossier de dumps des tests. Chaque appel est noté."""

    def __init__(self, dump_dir):
        self.dump_dir = dump_dir
        self.calls = []
        self.guests = {2001: {"vmid": 2001, "type": "lxc", "pool": "provern", "status": "running"}}
        self.fail = set()

    def _note(self, name, *args):
        self.calls.append((name, *args))
        if name in self.fail:
            raise PveError(f"{name} refusé")

    def wait(self, upid, on_line=None):
        self._note("wait", upid)
        if on_line and upid == "UPID:vzdump":
            on_line("INFO: starting new backup job")
            on_line(f"INFO: creating vzdump archive '{self.dump_dir / BID}'")
            (self.dump_dir / BID).write_bytes(b"x" * 10)
            on_line("INFO: Finished Backup of VM 2001")

    def guest(self, vmid):
        self._note("guest", vmid)
        return self.guests.get(vmid)

    def status(self, kind, vmid):
        self._note("status", kind, vmid)
        return self.guests[vmid]["status"]

    def power(self, kind, vmid, action):
        self._note("power", kind, vmid, action)

    def vzdump(self, vmid, storage):
        self._note("vzdump", vmid, storage)
        return "UPID:vzdump"

    def extract_config(self, volid):
        self._note("extract_config", volid)
        return CONFIG

    def backups(self, storage, vmid):
        self._note("backups", storage, vmid)
        return [
            f"{storage}:backup/{p.name}" for p in self.dump_dir.iterdir()
            if p.name.startswith((f"vzdump-lxc-{vmid}-", f"vzdump-qemu-{vmid}-"))
            and p.name.endswith((".tar.zst", ".vma.zst"))
        ]

    def delete_volume(self, storage, volid):
        self._note("delete_volume", storage, volid)
        name = volid.split("/", 1)[1]
        base = name.removesuffix(".tar.zst").removesuffix(".vma.zst")
        for p in list(self.dump_dir.iterdir()):
            # Comme Proxmox : l'archive, son .log et ses .notes.
            if p.name in (name, base + ".log", name + ".notes"):
                p.unlink()

    def restore(self, kind, vmid, volid, storage, pool, live=False):
        self._note("restore", kind, vmid, volid, storage, pool, live)


@pytest.fixture
def api(monkeypatch, dump_dir):
    fake = FakePve(dump_dir)
    monkeypatch.setattr(worker, "pve", lambda: fake)
    monkeypatch.setattr(worker, "STORAGE", "backup")
    monkeypatch.setattr(worker, "DUMP_DIR", str(dump_dir))
    monkeypatch.setattr(worker, "POOL", "provern")
    return fake


def names(api):
    return [c[0] for c in api.calls]


def test_sauvegarde(api, dump_dir):
    worker.process_job({"vmid": 2001, "action": "create"})

    assert ("vzdump", 2001, "backup") in api.calls
    s = state.load(2001)
    assert s["backups"][0]["file"] == BID and s["backups"][0]["size"] == 10
    last = s["jobs"]["last"]
    assert last["status"] == "done" and last["file"] == BID
    assert "current" not in s["jobs"]


def test_sauvegarde_en_echec(api):
    api.fail.add("wait")

    worker.process_job({"vmid": 2001, "action": "create"})

    last = state.load(2001)["jobs"]["last"]
    assert last["status"] == "error" and "wait refusé" in last["error"]
    assert state.load(2001)["backups"] == []


def test_restauration_par_dessus_le_ct(api):
    worker.process_job({"vmid": 2001, "action": "restore", "backup_id": BID})

    assert ("extract_config", f"backup:backup/{BID}") in api.calls
    # Arrêt, restauration forcée (le CT garde son pool, redonné quand même), démarrage.
    assert names(api)[-3:] == ["power", "restore", "power"]
    assert api.calls[-3] == ("power", "lxc", 2001, "stop")
    assert api.calls[-2] == ("restore", "lxc", 2001, f"backup:backup/{BID}", "local-lvm", "provern", False)
    assert api.calls[-1] == ("power", "lxc", 2001, "start")
    last = state.load(2001)["jobs"]["last"]
    assert last["status"] == "done" and last["action"] == "restore" and last["file"] == BID


def test_restauration_ct_arrete(api):
    api.guests[2001]["status"] = "stopped"

    worker.process_job({"vmid": 2001, "action": "restore", "backup_id": BID})

    assert ("power", "lxc", 2001, "stop") not in api.calls
    assert api.calls[-1] == ("power", "lxc", 2001, "start")


def test_restauration_ct_disparu_dans_le_pool(api):
    bid = BID.replace("2001", "2002")

    worker.process_job({"vmid": 2002, "action": "restore", "backup_id": bid})

    restore = next(c for c in api.calls if c[0] == "restore")
    assert restore[5] == "provern"
    assert ("status", "lxc", 2002) not in api.calls
    assert state.load(2002)["jobs"]["last"]["status"] == "done"


def test_lecture_impossible_rien_touche(api):
    api.fail.add("guest")

    worker.process_job({"vmid": 2001, "action": "restore", "backup_id": BID})

    assert "power" not in names(api) and "restore" not in names(api)
    assert state.load(2001)["jobs"]["last"]["status"] == "error"


def test_echec_garde_dans_letat(api):
    api.fail.add("restore")

    worker.process_job({"vmid": 2001, "action": "restore", "backup_id": BID})

    last = state.load(2001)["jobs"]["last"]
    assert last["status"] == "error" and "restore refusé" in last["error"]
    assert last["finished"] >= last["started"]


def test_suppression(api, dump_dir):
    (dump_dir / BID).write_bytes(b"x")
    state.save(2001, {"backups": [{"file": BID, "date": 1, "size": 1}]})

    worker.process_job({"vmid": 2001, "action": "delete", "backup_id": BID})

    assert ("delete_volume", "backup", f"backup:backup/{BID}") in api.calls
    assert not (dump_dir / BID).exists()
    s = state.load(2001)
    assert s["backups"] == [] and s["jobs"]["last"]["status"] == "done"


def test_purge(api, dump_dir):
    files = [
        BID,
        BID.replace(".tar.zst", ".log"),
        BID + ".notes",
        "vzdump-qemu-2001-2026_12_01-08_00_00.vma.zst",
    ]
    others = ["vzdump-lxc-20010-2026_12_04-08_00_00.tar.zst", "vzdump-lxc-2002-2026_12_04-08_00_00.tar.zst"]
    for f in files + others:
        (dump_dir / f).write_bytes(b"x")
    state.save(2001, {"backups": [{"file": BID, "date": 1, "size": 1}]})

    worker.process_job({"vmid": 2001, "action": "purge"})

    assert sorted(p.name for p in dump_dir.iterdir()) == sorted(others)
    s = state.load(2001)
    assert s["backups"] == []
    assert s["jobs"]["last"]["status"] == "done" and s["jobs"]["last"]["removed"] == 2


def test_configuration_sans_instantanes():
    cfg = worker.parse_config(CONFIG)
    assert cfg["rootfs"] == "local-lvm:vm-2001-disk-0,size=8G"
    assert worker.get_storage_from_config(cfg, True) == "local-lvm"


# ------------------------------------------------------------- Client Proxmox


class Recorder(Pve):
    """Client réel, transport HTTP remplacé : vérifie les appels envoyés."""

    def __init__(self, responses):
        super().__init__("https://127.0.0.1:8006", "backupd@pve!worker", "s3cret", None, "pmx2")
        self.sent = []
        self.responses = responses

    def request(self, method, path, params=None):
        self.sent.append((method, path, params))
        return self.responses.pop(0) if self.responses else None


def test_client_restauration_lxc():
    c = Recorder(["UPID:x", {"status": "stopped", "exitstatus": "OK", "type": "vzrestore"}])
    c.restore("lxc", 2001, "backup:backup/" + BID, "local-lvm", "provern")
    method, path, params = c.sent[0]
    assert (method, path) == ("POST", "/nodes/pmx2/lxc")
    assert params == {
        "vmid": 2001, "storage": "local-lvm", "force": 1, "unique": 0, "pool": "provern",
        "ostemplate": "backup:backup/" + BID, "restore": 1,
    }


def test_client_tache_en_echec():
    c = Recorder([{"status": "stopped", "exitstatus": "unable to restore", "type": "vzrestore"}])
    with pytest.raises(PveError, match="unable to restore"):
        c.wait("UPID:x", poll=0)


def test_client_suppression_volume_encode():
    c = Recorder([None])
    c.delete_volume("backup", "backup:backup/" + BID)
    assert c.sent[0][1] == f"/nodes/pmx2/storage/backup/content/backup%3Abackup%2F{BID}"


def test_client_secret_dans_l_entete_seulement():
    c = Recorder([])
    assert c._auth == "PVEAPIToken=backupd@pve!worker=s3cret"
    assert "s3cret" not in c.url
