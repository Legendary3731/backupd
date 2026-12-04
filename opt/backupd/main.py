from fastapi import Depends, FastAPI, HTTPException, Request
import time
import os
import threading
import ipaddress
from glob import glob

from security import (
    build_policy,
    canonical_request,
    check_timestamp,
    consume_nonce,
    get_secret,
    parse_timestamp,
    validate_bid,
    verify_signature,
)

from state import load, save
from worker import DUMP_DIR, job_queue, start_worker
from logger import get_logger

app = FastAPI()

log = get_logger("api")

LAST_ACTION = {}
COOLDOWN_LOCK = threading.Lock()


def _parse_networks(value: str):
    networks = []
    for item in value.split(","):
        item = item.strip()
        if item:
            networks.append(ipaddress.ip_network(item, strict=False))
    return networks


# Relais (reverse proxy) dont l'en-tête X-Forwarded-For est cru. Vide par
# défaut : sans relais, cet en-tête est forgeable et ne doit pas compter.
TRUSTED_PROXIES = _parse_networks(os.environ.get("BACKUPD_TRUSTED_PROXIES", ""))


@app.on_event("startup")
def start_worker_event():
    start_worker()


def get_ip(request: Request) -> str:
    peer = request.client.host if request.client else ""
    forwarded = request.headers.get("x-forwarded-for")
    if not forwarded or not TRUSTED_PROXIES:
        return peer
    try:
        peer_ip = ipaddress.ip_address(peer)
    except ValueError:
        return peer
    if not any(peer_ip in net for net in TRUSTED_PROXIES):
        return peer
    # Le relais de confiance ajoute l'adresse qu'il a vue en dernier.
    return forwarded.split(",")[-1].strip()


def check_cooldown(vmid: int, cooldown: int):
    now = time.time()
    with COOLDOWN_LOCK:
        last = LAST_ACTION.get(vmid, 0)
        remaining = int(cooldown - (now - last))
        if remaining > 0:
            return False, remaining
        LAST_ACTION[vmid] = now
    return True, 0


# ============================
# AUTH
# ============================


def _deny(ip: str, reason: str, detail: str, vmid=None):
    who = f" vmid={vmid}" if vmid is not None else ""
    log.warning(f"ip={ip}{who} auth=fail reason={reason}")
    raise HTTPException(403, detail)


def _check_network(ip: str, allowed_networks, vmid: int):
    if not allowed_networks:
        return
    try:
        client_ip = ipaddress.ip_address(ip)
    except ValueError:
        _deny(ip, "invalid_ip", "invalid ip", vmid)

    for net in allowed_networks:
        try:
            if client_ip in ipaddress.ip_network(net):
                return
        except ValueError:
            continue

    _deny(ip, "network_restricted", "network restricted", vmid)


async def authenticate(request: Request) -> dict:
    """Vérifie la requête signée et renvoie la politique de la clé.

    Ordre : clé connue, réseau, horodatage, signature, puis seulement nonce
    (un nonce n'est consommé que par une requête authentique).
    """
    ip = get_ip(request)
    headers = request.headers

    key_id = headers.get("x-key-id", "")
    if not key_id:
        _deny(ip, "missing_key", "missing key")

    secret = get_secret(key_id)
    if not secret:
        _deny(ip, "invalid_key", "invalid key")

    vmid = int(key_id)
    policy = build_policy(vmid)

    _check_network(ip, policy.get("allowed_networks", []), vmid)

    timestamp = headers.get("x-timestamp", "")
    if not check_timestamp(parse_timestamp(timestamp)):
        _deny(ip, "timestamp", "timestamp", vmid)

    nonce = headers.get("x-nonce", "")
    body = await request.body()
    canonical = canonical_request(
        key_id,
        request.method,
        request.url.path,
        request.url.query,
        timestamp,
        nonce,
        body,
    )
    if not verify_signature(secret, canonical, headers.get("x-signature", "")):
        _deny(ip, "invalid_signature", "signature", vmid)

    if not consume_nonce(key_id, nonce):
        _deny(ip, "replay", "replay", vmid)

    return policy


async def auth_read(request: Request) -> dict:
    return await authenticate(request)


async def auth_write(request: Request) -> dict:
    key_data = await authenticate(request)
    ip = get_ip(request)
    vmid = key_data["vmid"]

    cooldown_ok, remaining = check_cooldown(vmid, key_data["cooldown"])
    if not cooldown_ok:
        log.warning(f"ip={ip} vmid={vmid} auth=fail reason=cooldown remaining={remaining}")
        raise HTTPException(
            status_code=429,
            detail={
                "error": "cooldown",
                "message": "Trop de requêtes. Veuillez réessayer plus tard.",
                "remaining_seconds": remaining,
                "cooldown": key_data["cooldown"],
            }
        )

    log.info(f"ip={ip} vmid={vmid} auth=ok")
    return key_data


# ============================
# LIST
# ============================
@app.get("/backups")
def list_backups(
    request: Request,
    key_data: dict = Depends(auth_read),
):
    vmid = key_data["vmid"]
    ip = get_ip(request)

    log.info(f"ip={ip} vmid={vmid} action=list")

    state = load(vmid)

    dump_files = (
        glob(f"{DUMP_DIR}/vzdump-lxc-{vmid}-*.tar.zst") +
        glob(f"{DUMP_DIR}/vzdump-qemu-{vmid}-*.vma.zst")
    )

    fs_files = {os.path.basename(path): path for path in dump_files}
    state_backups = {b["file"]: b for b in state.get("backups", [])}
    new_backups = []

    for fname, b in state_backups.items():
        if fname in fs_files:
            new_backups.append(b)

    for fname, path in fs_files.items():
        if fname not in state_backups:
            new_backups.append({
                "file": fname,
                "date": os.path.getmtime(path),
                "size": os.path.getsize(path),
            })

    state["backups"] = sorted(new_backups, key=lambda b: b["date"])
    save(vmid, state)

    total_size = sum(b["size"] for b in state["backups"])
    result = dict(state)
    result["count"] = len(state["backups"])
    result["max_backups"] = key_data.get("max_backups", 0)
    result["total_size_mb"] = round(total_size / 1024 / 1024, 2)
    result["total_backups_size"] = key_data.get("total_backups_size", 0)
    result["quota"] = {
        "max_backups": key_data.get("max_backups", 0),
        "total_backups_size": key_data.get("total_backups_size", 0),
    }

    return result


# ============================
# STATUS
# ============================
@app.get("/backups/status")
def status(
    request: Request,
    key_data: dict = Depends(auth_read),
):
    vmid = key_data["vmid"]
    ip = get_ip(request)

    log.info(f"ip={ip} vmid={vmid} action=status")

    state = load(vmid)
    return {
        "job": state.get("jobs", {}).get("current"),
        "backups": state.get("backups", []),
    }


# ============================
# CREATE
# ============================
@app.post("/backups")
def create_backup(
    request: Request,
    key_data: dict = Depends(auth_write),
):
    vmid = key_data["vmid"]
    ip = get_ip(request)

    state = load(vmid)
    count = len(state.get("backups", []))
    max_backups = key_data.get("max_backups", 0)
    total_size = sum(b["size"] for b in state.get("backups", []))
    total_size_limit = key_data.get("total_backups_size", 0)

    if state.get("jobs", {}).get("current"):
        log.warning(f"ip={ip} vmid={vmid} action=create status=rejected reason=job_in_progress")
        raise HTTPException(409, detail={
            "error": "job_in_progress",
            "message": "Un job est déjà en cours pour cette VM. Attendez la fin avant de créer une nouvelle sauvegarde.",
            "count": count,
            "max_backups": max_backups,
            "total_size_mb": round(total_size / 1024 / 1024, 2),
            "total_backups_size": total_size_limit,
        })

    if max_backups > 0 and count >= max_backups:
        log.warning(f"ip={ip} vmid={vmid} action=create status=rejected reason=quota count={count} max={max_backups}")
        raise HTTPException(409, detail={
            "error": "quota_backups",
            "message": "Quota de backups atteint. Supprimez une backup avant.",
            "count": count,
            "max_backups": max_backups,
            "total_size_mb": round(total_size / 1024 / 1024, 2),
            "total_backups_size": total_size_limit,
        })

    if total_size_limit > 0 and total_size >= total_size_limit * 1024 * 1024:
        log.warning(f"ip={ip} vmid={vmid} action=create status=rejected reason=size_quota total_size={total_size} limit={total_size_limit * 1024 * 1024}")
        raise HTTPException(409, detail={
            "error": "quota_size",
            "message": "Quota de taille totale des backups atteint. Supprimez une backup avant.",
            "count": count,
            "max_backups": max_backups,
            "total_size_mb": round(total_size / 1024 / 1024, 2),
            "total_backups_size": total_size_limit,
        })

    job_queue.put({"vmid": vmid, "action": "create"})
    log.info(f"ip={ip} vmid={vmid} action=create status=queued")
    return {"status": "queued"}


# ============================
# DELETE
# ============================
@app.delete("/backups/{file}")
def delete_backup(
    file: str,
    request: Request,
    key_data: dict = Depends(auth_write),
):
    vmid = key_data["vmid"]
    ip = get_ip(request)

    if not validate_bid(file, vmid):
        raise HTTPException(400, "backup_id invalide")

    job_queue.put({"vmid": vmid, "action": "delete", "backup_id": file})
    log.info(f"ip={ip} vmid={vmid} action=delete status=queued file={file}")
    return {"status": "queued"}


# ============================
# RESTORE
# ============================
@app.post("/backups/{file}/restore")
def restore_backup(
    file: str,
    request: Request,
    key_data: dict = Depends(auth_write),
):
    vmid = key_data["vmid"]
    ip = get_ip(request)

    if not validate_bid(file, vmid):
        raise HTTPException(400, "backup_id invalide")

    job_queue.put({"vmid": vmid, "action": "restore", "backup_id": file})
    log.info(f"ip={ip} vmid={vmid} action=restore status=queued file={file}")
    return {"status": "queued"}
