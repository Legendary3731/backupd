"""Planification : créneaux, première vue, rattrapage, rotation après une sauvegarde planifiée."""

import datetime
import json
from pathlib import Path

import pytest
import scheduler
import security
import state
import worker
from test_worker import BID, FakePve

# Jeudi 2026-12-03, 03:00 : le créneau quotidien de 02:00 est échu.
NOW = datetime.datetime(2026, 12, 3, 3, 0)


def set_defaults(**values):
    cfg = security.load_config()
    cfg["defaults"].update(values)
    Path(security.CONFIG_FILE).write_text(json.dumps(cfg))


class Resources(FakePve):
    def resources(self):
        return [
            {"vmid": 2001, "type": "lxc"},
            {"vmid": 2002, "type": "lxc"},
            {"vmid": 2003, "type": "lxc", "template": 1},
        ]


@pytest.fixture
def api(monkeypatch, dump_dir):
    fake = Resources(dump_dir)
    monkeypatch.setattr(worker, "pve", lambda: fake)
    monkeypatch.setattr(worker, "STORAGE", "backup")
    monkeypatch.setattr(worker, "DUMP_DIR", str(dump_dir))
    return fake


def queued():
    jobs = []
    while not worker.job_queue.empty():
        jobs.append(worker.job_queue.get_nowait())
    worker.BUSY.clear()
    return jobs


@pytest.mark.parametrize(
    "policy, now, expected",
    [
        ({"schedule": "daily"}, NOW, datetime.datetime(2026, 12, 3, 2, 0)),
        ({"schedule": "daily"}, datetime.datetime(2026, 12, 3, 1, 0), datetime.datetime(2026, 12, 2, 2, 0)),
        ({"schedule": "daily", "schedule_at": "23:30"}, NOW, datetime.datetime(2026, 12, 2, 23, 30)),
        # Dimanche 2026-11-29 02:00, dernier dimanche avant jeudi.
        ({"schedule": "weekly"}, NOW, datetime.datetime(2026, 11, 29, 2, 0)),
        ({"schedule": "weekly", "schedule_weekday": 3}, NOW, datetime.datetime(2026, 12, 3, 2, 0)),
        ({"schedule": "weekly", "schedule_weekday": 3}, datetime.datetime(2026, 12, 3, 1, 0),
         datetime.datetime(2026, 11, 26, 2, 0)),
        ({"schedule": "none"}, NOW, None),
        ({}, NOW, None),
        # Réglages faux : valeurs par défaut.
        ({"schedule": "daily", "schedule_at": "25:99"}, NOW, datetime.datetime(2026, 12, 3, 2, 0)),
    ],
)
def test_dernier_creneau(policy, now, expected):
    assert scheduler.last_slot(policy, now) == expected


def test_prochain_creneau():
    assert scheduler.describe({"schedule": "weekly"}, NOW)["next"] == datetime.datetime(2026, 12, 6, 2, 0).timestamp()


def test_premiere_vue_sans_rattrapage(api):
    set_defaults(schedule="daily")

    assert scheduler.tick(NOW) == []
    assert state.load(2001)["last_scheduled"] == NOW.timestamp()
    assert "last_scheduled" not in state.load(2003)  # modèle : ignoré
    # Le lendemain, le créneau de 02:00 est pris.
    tomorrow = NOW + datetime.timedelta(days=1)
    assert scheduler.tick(tomorrow) == [2001, 2002]
    jobs = queued()
    assert jobs[0] == {"vmid": 2001, "action": "create", "scheduled": True,
                       "slot": datetime.datetime(2026, 12, 4, 2, 0).timestamp()}


def test_creneau_traite_une_fois(api):
    set_defaults(schedule="daily")
    state.save(2001, {"backups": [], "last_scheduled": NOW.timestamp() - 86400})
    state.save(2002, {"backups": [], "last_scheduled": NOW.timestamp()})

    assert scheduler.tick(NOW) == [2001]
    # Toujours en file : pas de doublon.
    assert scheduler.tick(NOW) == []
    worker.process_job(queued()[0])
    assert state.load(2001)["last_scheduled"] == datetime.datetime(2026, 12, 3, 2, 0).timestamp()
    assert scheduler.tick(NOW) == []


def test_vmid_redonne_sans_rattrapage(api):
    """Une VM disparue perd son créneau : la nouvelle VM qui reprend son VMID n'est
    pas sauvegardée dès sa création (vu sur pmx2 le 2026-12-07 : CT verrouillé
    pendant que le portail le démarrait)."""
    set_defaults(schedule="daily")
    state.save(2001, {"backups": [], "last_scheduled": NOW.timestamp() - 86400})
    state.save(2050, {"backups": [], "last_scheduled": NOW.timestamp() - 86400})

    scheduler.tick(NOW - datetime.timedelta(hours=2))  # 2050 absente de Proxmox
    queued()
    assert "last_scheduled" not in state.load(2050)
    api.resources = lambda: [{"vmid": 2050, "type": "lxc"}]  # VMID redonné
    assert scheduler.tick(NOW) == []
    assert state.load(2050)["last_scheduled"] == NOW.timestamp()


def test_purge_oublie_le_creneau(api):
    state.save(2001, {"backups": [], "last_scheduled": NOW.timestamp()})
    worker.process_job({"vmid": 2001, "action": "purge"})
    assert "last_scheduled" not in state.load(2001)


def test_purge_oublie_les_reglages_de_l_api(api):
    """Un CT de TP sans sauvegarde (rythme « none ») : le VMID redonné à un autre CT
    retrouve la politique générale ; le réglage de sécurité reste."""
    security.set_override(2001, {"schedule": "none", "max_backups": 1, "allowed_networks": ["10.0.0.0/8"]})
    worker.process_job({"vmid": 2001, "action": "purge"})
    assert security.load_config()["overrides"]["2001"] == {"allowed_networks": ["10.0.0.0/8"]}
    security.set_override(2002, {"schedule": "weekly"})
    worker.process_job({"vmid": 2002, "action": "purge"})
    assert "2002" not in security.load_config()["overrides"]


def test_reglage_propre_a_la_vm(api):
    set_defaults(schedule="daily")
    security.set_override(2002, {"schedule": "none"})
    for vmid in (2001, 2002):
        state.save(vmid, {"backups": [], "last_scheduled": 0})

    assert scheduler.tick(NOW) == [2001]
    queued()


def test_rotation_apres_planifiee(api, dump_dir):
    set_defaults(max_backups=2)
    old = ["vzdump-lxc-2001-2026_12_01-02_00_00.tar.zst", "vzdump-lxc-2001-2026_12_02-02_00_00.tar.zst"]
    for i, f in enumerate(old):
        (dump_dir / f).write_bytes(b"x")
    state.save(2001, {"backups": [{"file": f, "date": i + 1, "size": 1} for i, f in enumerate(old)]})

    worker.process_job({"vmid": 2001, "action": "create", "scheduled": True, "slot": 1.0})

    last = state.load(2001)["jobs"]["last"]
    assert last["status"] == "done" and last["scheduled"] and last["rotated"] == [old[0]]
    assert sorted(p.name for p in dump_dir.iterdir()) == sorted([old[1], BID])
    s = state.load(2001)
    assert [b["file"] for b in s["backups"]] == [old[1], BID]
    assert s["backups"][-1]["scheduled"] is True
    assert s["last_scheduled"] == 1.0


def test_pas_de_rotation_pour_une_sauvegarde_manuelle(api, dump_dir):
    set_defaults(max_backups=1)
    old = "vzdump-lxc-2001-2026_12_01-02_00_00.tar.zst"
    (dump_dir / old).write_bytes(b"x")
    state.save(2001, {"backups": [{"file": old, "date": 1, "size": 1}]})

    worker.process_job({"vmid": 2001, "action": "create"})

    assert (dump_dir / old).exists()
    assert "rotated" not in state.load(2001)["jobs"]["last"]


def test_rotation_sur_la_taille(api, dump_dir):
    set_defaults(max_backups=0, total_backups_size=1)  # 1 Mio
    old = "vzdump-lxc-2001-2026_12_01-02_00_00.tar.zst"
    (dump_dir / old).write_bytes(b"x" * 1024 * 1024)
    state.save(2001, {"backups": [{"file": old, "date": 1, "size": 1024 * 1024}]})

    worker.process_job({"vmid": 2001, "action": "create", "scheduled": True, "slot": 1.0})

    assert state.load(2001)["jobs"]["last"]["rotated"] == [old]


def test_planificateur_sans_proxmox(monkeypatch):
    def broken():
        raise RuntimeError("token absent")

    monkeypatch.setattr(worker, "pve", broken)
    with pytest.raises(RuntimeError):
        scheduler.tick(NOW)
