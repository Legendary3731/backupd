import glob
import queue
import threading
import time
import os
import re

from pve import Pve
from security import POLICY_FIELDS, build_policy, set_override
from state import STATE_DIR, load, save
from logger import get_logger

job_queue = queue.Queue()
VM_LOCKS = {}

# VM qui ont un job en file ou en cours : une seule à la fois par VM.
BUSY = set()
BUSY_LOCK = threading.Lock()

log = get_logger("worker")


def enqueue(job) -> bool:
    """Met le job en file ; False si la VM en a déjà un en file ou en cours."""
    vmid = job["vmid"]
    with BUSY_LOCK:
        if vmid in BUSY or load(vmid).get("jobs", {}).get("current"):
            return False
        BUSY.add(vmid)
    job_queue.put(job)
    return True


def recover_interrupted():
    """Au démarrage : un job « en cours » dans l'état a été interrompu (arrêt du
    service). Il est noté en échec pour ne pas bloquer la VM indéfiniment."""
    if not os.path.isdir(STATE_DIR):
        return
    for entry in os.scandir(STATE_DIR):
        if not entry.name.endswith(".json") or not entry.name[:-5].isdigit():
            continue
        vmid = int(entry.name[:-5])
        s = load(vmid)
        current = s.get("jobs", {}).pop("current", None)
        if not current:
            continue
        s["jobs"]["last"] = {
            "action": current.get("action"),
            "file": current.get("file"),
            "status": "interrupted",
            "error": "service arrêté pendant le job",
            "started": current.get("started"),
            "finished": time.time(),
        }
        save(vmid, s)
        log.warning(f"vmid={vmid} action={current.get('action')} status=interrupted")

# Stockage Proxmox des sauvegardes et son dossier de dumps (réglables par le service systemd).
STORAGE = os.environ.get("BACKUPD_STORAGE", "local")
DUMP_DIR = os.environ.get("BACKUPD_DUMP_DIR", "/var/lib/vz/dump")
# Pool où remettre une VM restaurée qui n'existe plus (le token n'a de droits que là).
POOL = os.environ.get("BACKUPD_POOL") or None

_PVE = None


def pve() -> Pve:
    """Client de l'API Proxmox, créé au premier job (token lu à ce moment-là)."""
    global _PVE
    if _PVE is None:
        _PVE = Pve.from_env()
    return _PVE


ARCHIVE_RE = re.compile(r"archive '([^']+)'")


def sync_backups(vmid: int) -> dict:
    """Accorde la liste des sauvegardes de l'état aux fichiers du dossier de
    dumps (une sauvegarde supprimée à la main disparaît, une autre apparaît)."""
    state = load(vmid)
    paths = {
        os.path.basename(p): p
        for p in glob.glob(os.path.join(DUMP_DIR, f"vzdump-lxc-{vmid}-*.tar.zst"))
        + glob.glob(os.path.join(DUMP_DIR, f"vzdump-qemu-{vmid}-*.vma.zst"))
    }
    known = {b["file"]: b for b in state.get("backups", [])}
    backups = [b for f, b in known.items() if f in paths]
    for fname, path in paths.items():
        if fname not in known:
            backups.append({"file": fname, "date": os.path.getmtime(path), "size": os.path.getsize(path)})
    state["backups"] = sorted(backups, key=lambda b: b["date"])
    save(vmid, state)
    return state


def rotate(api, vmid: int, keep: str) -> list[str]:
    """Après une sauvegarde planifiée : supprime les plus anciennes tant que le
    quota de la VM (nombre, taille totale) est dépassé. La nouvelle est gardée."""
    policy = build_policy(vmid)
    max_backups = policy.get("max_backups", 0)
    limit = policy.get("total_backups_size", 0) * 1024 * 1024
    backups = sync_backups(vmid)["backups"]
    removed = []
    while len(backups) > 1 and backups[0]["file"] != keep:
        over_count = max_backups > 0 and len(backups) > max_backups
        over_size = limit > 0 and sum(b["size"] for b in backups) > limit
        if not (over_count or over_size):
            break
        oldest = backups.pop(0)
        api.delete_volume(STORAGE, f"{STORAGE}:backup/{oldest['file']}")
        removed.append(oldest["file"])
        log.info(f"vmid={vmid} action=rotate status=done file={oldest['file']}")
    if removed:
        state = load(vmid)
        state["backups"] = [b for b in state.get("backups", []) if b["file"] not in removed]
        save(vmid, state)
    return removed


def mark_scheduled(vmid: int, when: float):
    """Note le dernier créneau planifié traité, sous le verrou de la VM."""
    with VM_LOCKS.setdefault(vmid, threading.Lock()):
        state = load(vmid)
        state["last_scheduled"] = when
        save(vmid, state)


def forget_scheduled(vmid: int):
    """La VM a disparu : son VMID pourra être redonné à une nouvelle VM, qui ne doit
    pas hériter de son créneau (elle serait sauvegardée dès sa création, verrouillée
    pendant que son créateur la démarre)."""
    with VM_LOCKS.setdefault(vmid, threading.Lock()):
        state = load(vmid)
        if state.pop("last_scheduled", None) is not None:
            save(vmid, state)


def parse_config(text: str) -> dict:
    """Configuration d'une sauvegarde (`vzdump/extractconfig`), section principale."""
    config = {}
    for line in text.splitlines():
        if line.startswith("["):  # instantanés : hors de la configuration courante
            break
        if ":" in line and not line.startswith("#"):
            key, _, value = line.partition(":")
            config[key.strip()] = value.strip()
    return config


def get_storage_from_config(cfg: dict, is_lxc: bool) -> str | None:
    if is_lxc:
        rootfs = cfg.get("rootfs", "")
        if ":" in rootfs:
            return rootfs.split(":")[0]
    else:
        for key, val in cfg.items():
            if re.match(r"(scsi|virtio|ide|sata)\d+", key) and ":" in val:
                return val.split(":")[0]
    return None


def run_worker():
    while True:
        job = job_queue.get()
        try:
            process_job(job)
        finally:
            job_queue.task_done()


def process_job(job):
    """Exécute un job ; son résultat est gardé dans l'état (`jobs.last`)."""
    vmid = job["vmid"]
    action = job["action"]

    VM_LOCKS.setdefault(vmid, threading.Lock())

    with VM_LOCKS[vmid]:
        state = load(vmid)
        state.setdefault("jobs", {})["current"] = {
            "action": action,
            "started": time.time(),
            "file": None,
            "current_size": 0,
        }
        if job.get("scheduled"):
            # Le créneau est consommé, même en cas d'échec : pas de relance en boucle.
            state["last_scheduled"] = job["slot"]
        save(vmid, state)

        t_start = time.time()
        log.info(f"vmid={vmid} action={action} status=start")

        # Résultat gardé dans l'état : un échec doit être visible par l'API.
        result = {
            "action": action,
            "file": job.get("backup_id"),
            "status": "error",
            "error": None,
            "started": t_start,
        }
        if job.get("scheduled"):
            result["scheduled"] = True

        try:
            api = pve()

            # ---------------- CREATE ----------------
            if action == "create":
                dump = {"path": None}

                def follow(line):
                    if dump["path"] is None:
                        m = ARCHIVE_RE.search(line)
                        if m:
                            dump["path"] = m.group(1)
                            log.info(f"vmid={vmid} action=create file={dump['path']} status=writing")
                            s = load(vmid)
                            s["jobs"]["current"]["file"] = dump["path"]
                            save(vmid, s)
                    if dump["path"] and os.path.exists(dump["path"]):
                        s = load(vmid)
                        s["jobs"]["current"]["current_size"] = os.path.getsize(dump["path"])
                        save(vmid, s)

                api.wait(api.vzdump(vmid, STORAGE), follow)
                dump_path = dump["path"]

                if not dump_path or not os.path.exists(dump_path):
                    raise RuntimeError("dump file not found after vzdump")

                size = os.path.getsize(dump_path)
                fname = os.path.basename(dump_path)
                result["file"] = fname

                s = load(vmid)
                entry = {"file": fname, "date": time.time(), "size": size}
                if job.get("scheduled"):
                    entry["scheduled"] = True
                s.setdefault("backups", []).append(entry)
                s["last_backup"] = time.time()
                save(vmid, s)

                elapsed = round(time.time() - t_start, 1)
                log.info(f"vmid={vmid} action=create status=done file={fname} size={size} elapsed={elapsed}s")

                # Planifiée : la plus ancienne laisse sa place (les sauvegardes manuelles,
                # elles, sont refusées au-delà du quota).
                if job.get("scheduled"):
                    result["rotated"] = rotate(api, vmid, fname)

            # ---------------- DELETE ----------------
            elif action == "delete":
                bid = job["backup_id"]

                if os.path.exists(os.path.join(DUMP_DIR, bid)):
                    api.delete_volume(STORAGE, f"{STORAGE}:backup/{bid}")
                    log.info(f"vmid={vmid} action=delete status=done file={bid}")
                else:
                    log.warning(f"vmid={vmid} action=delete file={bid} reason=file_not_found")

                state = load(vmid)
                state["backups"] = [
                    b for b in state.get("backups", [])
                    if b["file"] != bid
                ]
                save(vmid, state)

            # ---------------- PURGE ----------------
            # Toutes les sauvegardes de la VM (VM supprimée : son VMID pourra être
            # redonné, ses sauvegardes ne doivent pas suivre). Proxmox retire avec
            # chaque archive son journal (.log) et ses notes (.notes).
            elif action == "purge":
                volids = api.backups(STORAGE, vmid)
                for volid in volids:
                    api.delete_volume(STORAGE, volid)
                state = load(vmid)
                state["backups"] = []
                # VMID libéré : la prochaine VM qui le portera partira de zéro.
                state.pop("last_scheduled", None)
                save(vmid, state)
                # Réglages posés par l'API d'administration (rythme, quotas) : ils
                # suivaient la VM supprimée, pas la suivante. allowed_networks, réglage
                # de sécurité posé sur le nœud, reste.
                set_override(vmid, {f: None for f in (*POLICY_FIELDS, "schedule")})
                result["removed"] = len(volids)
                log.info(f"vmid={vmid} action=purge status=done removed={len(volids)}")

            # ---------------- RESTORE ----------------
            elif action == "restore":
                bid = job["backup_id"]

                is_lxc  = bid.startswith("vzdump-lxc-")
                is_qemu = bid.startswith("vzdump-qemu-")
                is_pbs  = bid.startswith("pbs:")

                if not (is_lxc or is_qemu or is_pbs):
                    raise RuntimeError(f"unknown backup type for bid={bid}")

                volid = bid if is_pbs else f"{STORAGE}:backup/{bid}"
                kind = "lxc" if is_lxc else "qemu"

                cfg = parse_config(api.extract_config(volid))
                storage = get_storage_from_config(cfg, is_lxc)

                if not storage:
                    raise RuntimeError(
                        f"impossible de déterminer le stockage depuis la config de {bid}"
                    )

                # Restauration par-dessus la VM (force) : elle garde son pool. Une VM
                # qui n'existe plus revient dans le pool de BackupD, seul endroit où le
                # token peut la créer. Une lecture impossible arrête tout avant l'arrêt.
                guest = api.guest(vmid)
                pool = (guest or {}).get("pool") or POOL

                log.info(f"vmid={vmid} action=restore type={kind} storage={storage} pool={pool} file={bid}")

                if guest and api.status(kind, vmid) == "running":
                    log.info(f"vmid={vmid} action=restore step=stop")
                    api.power(kind, vmid, "stop")

                log.info(f"vmid={vmid} action=restore step=restore")
                api.restore(kind, vmid, volid, storage, pool, live=is_pbs)

                if not is_pbs:  # live-restore démarre la VM lui-même
                    log.info(f"vmid={vmid} action=restore step=start")
                    api.power(kind, vmid, "start")

                elapsed = round(time.time() - t_start, 1)
                log.info(f"vmid={vmid} action=restore status=done file={bid} elapsed={elapsed}s")

            result["status"] = "done"

        except Exception as e:
            elapsed = round(time.time() - t_start, 1)
            result["error"] = str(e)[:500]
            log.error(f"vmid={vmid} action={action} status=error elapsed={elapsed}s error={e}", exc_info=True)

        finally:
            result["finished"] = time.time()
            s = load(vmid)
            jobs = s.setdefault("jobs", {})
            jobs.pop("current", None)
            jobs["last"] = result
            save(vmid, s)
            with BUSY_LOCK:
                BUSY.discard(vmid)


def start_worker():
    recover_interrupted()
    threading.Thread(target=run_worker, daemon=True).start()
