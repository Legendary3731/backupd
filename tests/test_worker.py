"""Worker : commandes Proxmox simulées, résultat du job gardé dans l'état."""

import subprocess

import pytest
import state
import worker

BID = "vzdump-lxc-2001-2026_12_04-08_00_00.tar.zst"


@pytest.fixture
def commands(monkeypatch):
    calls = []

    def fake_run(args, **kwargs):
        calls.append(args)
        return subprocess.CompletedProcess(args, 0, "", "")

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

    last = state.load(2001)["jobs"]["last"]
    assert last["status"] == "done" and last["action"] == "restore" and last["file"] == BID
    assert "current" not in state.load(2001)["jobs"]


def test_echec_garde_dans_letat(commands, monkeypatch):
    def fail(args, **kwargs):
        if args[:2] == ["pct", "restore"]:
            raise subprocess.CalledProcessError(255, args)
        return subprocess.CompletedProcess(args, 0, "", "")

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
