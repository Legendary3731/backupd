"""Sauvegardes planifiées.

Une politique générale dans `config.json` (`defaults`), qu'une VM peut remplacer
par son propre rythme (`overrides`, réglable par l'API d'administration) :

  "schedule": "none" | "daily" | "weekly"     rythme (défaut : none)
  "schedule_at": "02:00"                      heure locale du nœud (défaut 02:00)
  "schedule_weekday": 6                       jour du rythme hebdomadaire,
                                              0 = lundi … 6 = dimanche (défaut 6)

Toutes les minutes, le planificateur passe sur les VM que voit le token Proxmox
(celles du pool) et met en file une sauvegarde pour chaque créneau échu et pas
encore traité. Un créneau manqué (nœud arrêté) est rattrapé une fois, au
redémarrage. Une VM vue pour la première fois ne rattrape rien : son premier
créneau est le prochain. Une VM qui disparaît (ou dont les sauvegardes sont purgées)
perd son créneau : une nouvelle VM qui reprend son VMID est vue pour la première fois,
au lieu d'être sauvegardée dès sa création. Après une sauvegarde planifiée, les plus anciennes
laissent leur place si le quota de la VM est dépassé (worker.rotate).

BACKUPD_SCHEDULER=0 désactive le planificateur (tests, nœud de secours).
"""

import datetime
import os
import threading
import time

import worker
from logger import get_logger
from security import build_policy
from state import known_vmids, load

SCHEDULES = ("none", "daily", "weekly")
DEFAULT_AT = "02:00"
DEFAULT_WEEKDAY = 6
INTERVAL = 60

log = get_logger("scheduler")


def _at(policy: dict) -> tuple[int, int]:
    try:
        hour, minute = (int(x) for x in str(policy.get("schedule_at", DEFAULT_AT)).split(":"))
        if 0 <= hour < 24 and 0 <= minute < 60:
            return hour, minute
    except ValueError:
        pass
    return tuple(int(x) for x in DEFAULT_AT.split(":"))


def _weekday(policy: dict) -> int:
    day = policy.get("schedule_weekday", DEFAULT_WEEKDAY)
    return day if type(day) is int and 0 <= day <= 6 else DEFAULT_WEEKDAY


def last_slot(policy: dict, now: datetime.datetime) -> datetime.datetime | None:
    """Dernier créneau échu (<= now) selon la politique, None sans planification."""
    schedule = policy.get("schedule", "none")
    if schedule not in ("daily", "weekly"):
        return None
    hour, minute = _at(policy)
    slot = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if slot > now:
        slot -= datetime.timedelta(days=1)
    if schedule == "weekly":
        slot -= datetime.timedelta(days=(slot.weekday() - _weekday(policy)) % 7)
    return slot


def next_slot(policy: dict, now: datetime.datetime) -> datetime.datetime | None:
    last = last_slot(policy, now)
    if last is None:
        return None
    return last + datetime.timedelta(days=7 if policy.get("schedule") == "weekly" else 1)


def describe(policy: dict, now: datetime.datetime | None = None) -> dict:
    """Rythme effectif d'une VM, pour l'API."""
    now = now or datetime.datetime.now()
    nxt = next_slot(policy, now)
    hour, minute = _at(policy)
    return {
        "schedule": policy.get("schedule", "none"),
        "at": f"{hour:02d}:{minute:02d}",
        "weekday": _weekday(policy),
        "next": nxt.timestamp() if nxt else None,
    }


def tick(now: datetime.datetime | None = None) -> list[int]:
    """Un passage : met en file les sauvegardes échues ; renvoie leurs VMID."""
    now = now or datetime.datetime.now()
    queued = []
    resources = worker.pve().resources()
    seen = {r.get("vmid") for r in resources}
    for vmid in known_vmids():
        if vmid not in seen:
            worker.forget_scheduled(vmid)
    for res in resources:
        vmid = res.get("vmid")
        if not isinstance(vmid, int) or res.get("template"):
            continue
        slot = last_slot(build_policy(vmid), now)
        if slot is None:
            continue
        done = load(vmid).get("last_scheduled")
        if done is None:
            # Première fois vue : pas de rattrapage, on attend le prochain créneau.
            worker.mark_scheduled(vmid, now.timestamp())
            continue
        if done >= slot.timestamp():
            continue
        # Refusé si la VM a déjà un job : nouvel essai au passage suivant.
        if worker.enqueue({"vmid": vmid, "action": "create", "scheduled": True, "slot": slot.timestamp()}):
            log.info(f"vmid={vmid} action=create status=queued scheduled={slot:%Y-%m-%d %H:%M}")
            queued.append(vmid)
    return queued


def _loop():
    while True:
        try:
            tick()
        except Exception as e:  # Proxmox injoignable, token révoqué… : on réessaie.
            log.error(f"action=schedule status=error error={e}")
        time.sleep(INTERVAL)


def start():
    if os.environ.get("BACKUPD_SCHEDULER", "1") == "0":
        log.info("action=schedule status=disabled")
        return
    threading.Thread(target=_loop, daemon=True, name="scheduler").start()
