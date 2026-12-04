"""Worker : commandes Proxmox simulées, résultat du job gardé dans l'état."""

import json
import subprocess

import pytest
import state
import worker

BID = "vzdump-lxc-2001-2026_12_04-08_00_00.tar.zst"
RESOURCES = [
    {"vmid": 2001, "type": "lxc", "pool": "provern"},
    {"vmid": 2002, "type": "lxc"},
]


@pytest.fixture
def commands(monkeypatch):
    calls = []

    def fake_run(args, **kwargs):
        calls.append(args)
        out = json.dumps(RESOURCES) if args[:2] == ["pvesh", "get"] else ""
        return subprocess.CompletedProcess(args, 0, out, "")

    monkeypatch.setattr(worker.subprocess, "run", fake_run)
    monkeypatch.setattr(worker, "extract_backup_config", lambda bid: {"rootfs": "local-lvm:vm-2001-disk-0"})
    return calls


def test_restauration_depuis_le_stockage_regle(commands, monkeypatch):
    monkeypatch.setattr(worker, "STORAGE", "backup")
    seen = {}
    monkeypatch.setattr(
        worker, "extract_backup_config",
        lambda bid: seen.setdefault("bid", bid) and {"rootfs": "local-lvm:vm-2001-disk-0"},
    )

    worker.process_job({"vmid": 2001, "action": "restore", "backup_id": BID})

    assert seen["bid"] == f"backup:backup/{BID}"
    restore = next(c for c in commands if c[:2] == ["pct", "restore"])
    assert restore[3] == f"backup:backup/{BID}"
    assert restore[restore.index("--storage") + 1] == "local-lvm"
    # pct destroy retire la VM de son pool : la restauration l'y remet.
    assert restore[restore.index("--pool") + 1] == "provern"

    last = state.load(2001)["jobs"]["last"]
    assert last["status"] == "done" and last["action"] == "restore" and last["file"] == BID
    assert "current" not in state.load(2001)["jobs"]


def test_echec_garde_dans_letat(commands, monkeypatch):
    def fail(args, **kwargs):
        if args[:2] == ["pct", "restore"]:
            raise subprocess.CalledProcessError(255, args)
        out = json.dumps(RESOURCES) if args[:2] == ["pvesh", "get"] else ""
        return subprocess.CompletedProcess(args, 0, out, "")

    monkeypatch.setattr(worker.subprocess, "run", fail)

    worker.process_job({"vmid": 2001, "action": "restore", "backup_id": BID})

    last = state.load(2001)["jobs"]["last"]
    assert last["status"] == "error"
    assert "255" in last["error"]
    assert last["finished"] >= last["started"]


def test_suppression(commands, dump_dir):
    (dump_dir / BID).write_bytes(b"x")
    state.save(2001, {"backups": [{"file": BID, "date": 1, "size": 1}]})

    worker.process_job({"vmid": 2001, "action": "delete", "backup_id": BID})

    assert not (dump_dir / BID).exists()
    s = state.load(2001)
    assert s["backups"] == [] and s["jobs"]["last"]["status"] == "done"


def test_restauration_sans_pool(commands):
    worker.process_job({"vmid": 2002, "action": "restore", "backup_id": BID.replace("2001", "2002")})

    restore = next(c for c in commands if c[:2] == ["pct", "restore"])
    assert "--pool" not in restore
    assert state.load(2002)["jobs"]["last"]["status"] == "done"


def test_pool_illisible_rien_detruit(commands, monkeypatch):
    def fail(args, **kwargs):
        commands.append(args)
        if args[:2] == ["pvesh", "get"]:
            raise subprocess.CalledProcessError(1, args)
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(worker.subprocess, "run", fail)

    worker.process_job({"vmid": 2001, "action": "restore", "backup_id": BID})

    assert not any(c[:2] in (["pct", "stop"], ["pct", "destroy"]) for c in commands)
    assert state.load(2001)["jobs"]["last"]["status"] == "error"


def test_purge(commands, dump_dir):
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
