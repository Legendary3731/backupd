import glob
import json
import queue
import threading
import subprocess
import time
import os
import re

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


def vm_pool(vmid: int) -> str | None:
    """Pool Proxmox de la VM. `pct destroy` et `qm destroy` l'en retirent : la
    restauration l'y remet (`--pool`), sinon un client limité au pool (le portail)
    perdrait la VM. Une lecture impossible fait échouer la restauration avant
    toute destruction."""
    out = subprocess.run(
        ["pvesh", "get", "/cluster/resources", "--type", "vm", "--output-format", "json"],
        check=True, capture_output=True, text=True,
    ).stdout
    for res in json.loads(out):
        if res.get("vmid") == vmid:
            return res.get("pool") or None
    return None


def vm_dumps(vmid: int) -> list[str]:
    """Fichiers de sauvegarde de la VM dans le dossier de dumps."""
    return (
        glob.glob(os.path.join(DUMP_DIR, f"vzdump-lxc-{vmid}-*.tar.zst"))
        + glob.glob(os.path.join(DUMP_DIR, f"vzdump-qemu-{vmid}-*.vma.zst"))
    )

ARCHIVE_RE = re.compile(r"archive '([^']+)'")


def extract_backup_config(bid: str) -> dict:
    try:
        result = subprocess.run(
            ["pvesm", "extractconfig", bid],
            capture_output=True, text=True, check=True
        )
    except subprocess.CalledProcessError as e:
        log.warning(f"bid={bid} extractconfig=fail reason={e.stderr.strip()}")
        return {}

    config = {}
    for line in result.stdout.splitlines():
        if ":" in line and not line.startswith("#"):
            key, _, value = line.partition(":")
            config[key.strip()] = value.strip()

    log.info(f"bid={bid} extractconfig=ok keys={list(config.keys())}")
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

        try:
            # ---------------- CREATE ----------------
            if action == "create":
                proc = subprocess.Popen(
                    [
                        "vzdump", str(vmid),
                        "--mode", "snapshot",
                        "--compress", "zstd",
                        "--storage", STORAGE,
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                )

                dump_path = None

                for line in proc.stdout:
                    if dump_path is None:
                        m = ARCHIVE_RE.search(line)
                        if m:
                            dump_path = m.group(1)
                            log.info(f"vmid={vmid} action=create file={dump_path} status=writing")
                            s = load(vmid)
                            s["jobs"]["current"]["file"] = dump_path
                            save(vmid, s)

                    if dump_path and os.path.exists(dump_path):
                        s = load(vmid)
                        s["jobs"]["current"]["current_size"] = os.path.getsize(dump_path)
                        save(vmid, s)

                rc = proc.wait()
                if rc != 0:
                    raise RuntimeError(f"vzdump exited with code {rc}")

                if not dump_path or not os.path.exists(dump_path):
                    raise RuntimeError("dump file not found after vzdump")

                size = os.path.getsize(dump_path)
                fname = os.path.basename(dump_path)
                result["file"] = fname

                s = load(vmid)
                s.setdefault("backups", []).append({
                    "file": fname,
                    "date": time.time(),
                    "size": size,
                })
                s["last_backup"] = time.time()
                save(vmid, s)

                elapsed = round(time.time() - t_start, 1)
                log.info(f"vmid={vmid} action=create status=done file={fname} size={size} elapsed={elapsed}s")

            # ---------------- DELETE ----------------
            elif action == "delete":
                bid = job["backup_id"]
                path = os.path.join(DUMP_DIR, bid)

                state = load(vmid)
                state["backups"] = [
                    b for b in state.get("backups", [])
                    if b["file"] != bid
                ]

                if os.path.exists(path):
                    os.remove(path)
                    log.info(f"vmid={vmid} action=delete status=done file={bid}")
                else:
                    log.warning(f"vmid={vmid} action=delete file={bid} reason=file_not_found")

                save(vmid, state)

            # ---------------- PURGE ----------------
            # Toutes les sauvegardes de la VM (VM supprimée : son VMID pourra être
            # redonné, ses sauvegardes ne doivent pas suivre).
            elif action == "purge":
                removed = len(vm_dumps(vmid))
                # Sauvegardes, journaux (.log) et notes (.notes) de vzdump.
                for kind in ("lxc", "qemu"):
                    for path in glob.glob(os.path.join(DUMP_DIR, f"vzdump-{kind}-{vmid}-*")):
                        os.remove(path)
                state = load(vmid)
                state["backups"] = []
                save(vmid, state)
                result["removed"] = removed
                log.info(f"vmid={vmid} action=purge status=done removed={removed}")

            # ---------------- RESTORE ----------------
            elif action == "restore":
                bid = job["backup_id"]

                is_lxc  = bid.startswith("vzdump-lxc-")
                is_qemu = bid.startswith("vzdump-qemu-")
                is_pbs  = bid.startswith("pbs:")

                if not (is_lxc or is_qemu or is_pbs):
                    raise RuntimeError(f"unknown backup type for bid={bid}")

                bid_full = bid if is_pbs else f"{STORAGE}:backup/{bid}"
                vm_type = "lxc" if is_lxc else "kvm"

                cfg = extract_backup_config(bid_full)
                storage = get_storage_from_config(cfg, is_lxc)

                if not storage:
                    raise RuntimeError(
                        f"impossible de déterminer le stockage depuis la config de {bid}"
                    )

                pool = vm_pool(vmid)
                pool_args = ["--pool", pool] if pool else []

                log.info(f"vmid={vmid} action=restore type={vm_type} storage={storage} pool={pool} file={bid}")

                if is_lxc:
                    log.info(f"vmid={vmid} action=restore step=stop")
                    subprocess.run(["pct", "stop", str(vmid)], check=False)

                    log.info(f"vmid={vmid} action=restore step=destroy")
                    subprocess.run(["pct", "destroy", str(vmid)], check=False)

                    log.info(f"vmid={vmid} action=restore step=restore")
                    subprocess.run(
                        ["pct", "restore", str(vmid), bid_full,
                         "--storage", storage,
                         "--force",
                         "--unique", "0", *pool_args],
                        check=True
                    )

                    log.info(f"vmid={vmid} action=restore step=start")
                    subprocess.run(["pct", "start", str(vmid)], check=True)

                else:
                    log.info(f"vmid={vmid} action=restore step=stop")
                    subprocess.run(["qm", "stop", str(vmid)], check=False)

                    log.info(f"vmid={vmid} action=restore step=destroy")
                    subprocess.run(["qm", "destroy", str(vmid)], check=False)

                    if is_pbs:
                        log.info(f"vmid={vmid} action=restore step=live_restore (PBS)")
                        subprocess.run(
                            ["qmrestore", bid, str(vmid),
                             "--storage", storage,
                             "--force",
                             "--unique", "0",
                             "--live-restore", *pool_args],
                            check=True
                        )
                    else:
                        log.info(f"vmid={vmid} action=restore step=restore")
                        subprocess.run(
                            ["qmrestore", bid_full, str(vmid),
                             "--storage", storage,
                             "--force",
                             "--unique", "0", *pool_args],
                            check=True
                        )

                        log.info(f"vmid={vmid} action=restore step=start")
                        subprocess.run(["qm", "start", str(vmid)], check=True)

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
