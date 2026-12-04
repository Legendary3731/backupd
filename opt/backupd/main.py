from fastapi import Depends, FastAPI, HTTPException, Request
import time
import os
import threading
import ipaddress
from glob import glob

from security import (
    POLICY_FIELDS,
    admin_allows,
    build_policy,
    canonical_request,
    check_timestamp,
    consume_nonce,
    get_admin,
    get_secret,
    load_config,
    parse_timestamp,
    set_override,
    validate_bid,
    verify_signature,
)

from state import load, save
from worker import DUMP_DIR, enqueue, start_worker
from logger import get_logger

app = FastAPI()

log = get_logger("api")

LAST_ACTION = {}
COOLDOWN_LOCK = threading.Lock()

# Plus grand VMID accepté par Proxmox.
MAX_VMID = 999_999_999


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


def _deny(ip: str, reason: str, detail: str, who: str = ""):
    log.warning(f"ip={ip}{who} auth=fail reason={reason}")
    raise HTTPException(403, detail)


def _check_network(ip: str, allowed_networks, who: str):
    if not allowed_networks:
        return
    try:
        client_ip = ipaddress.ip_address(ip)
    except ValueError:
        _deny(ip, "invalid_ip", "invalid ip", who)

    for net in allowed_networks:
        try:
            if client_ip in ipaddress.ip_network(net):
                return
        except ValueError:
            continue

    _deny(ip, "network_restricted", "network restricted", who)


async def _verify_request(request: Request, key_id: str, secret: str, allowed_networks, who: str):
    """Contrôles communs à toute clé, dans cet ordre : réseau, horodatage,
    signature, puis seulement nonce (consommé par une requête authentique)."""
    ip = get_ip(request)
    headers = request.headers

    _check_network(ip, allowed_networks, who)

    timestamp = headers.get("x-timestamp", "")
    if not check_timestamp(parse_timestamp(timestamp)):
        _deny(ip, "timestamp", "timestamp", who)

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
        _deny(ip, "invalid_signature", "signature", who)

    if not consume_nonce(key_id, nonce):
        _deny(ip, "replay", "replay", who)


async def authenticate(request: Request) -> dict:
    """Clé d'une VM : renvoie la politique de la VM."""
    ip = get_ip(request)
    key_id = request.headers.get("x-key-id", "")
    if not key_id:
        _deny(ip, "missing_key", "missing key")

    secret = get_secret(key_id)
    if not secret:
        _deny(ip, "invalid_key", "invalid key")

    vmid = int(key_id)
    policy = build_policy(vmid)
    await _verify_request(request, key_id, secret, policy.get("allowed_networks", []), f" vmid={vmid}")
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


async def auth_admin(request: Request) -> dict:
    """Clé d'administration (`admin:<nom>`) : renvoie sa description."""
    ip = get_ip(request)
    key_id = request.headers.get("x-key-id", "")
    if not key_id:
        _deny(ip, "missing_key", "missing key")

    admin = get_admin(key_id)
    if not admin:
        _deny(ip, "invalid_key", "invalid key")

    await _verify_request(request, key_id, admin["key"], admin["allowed_networks"], f" key={key_id}")
    return admin


def admin_vm(vmid: int, request: Request, admin: dict) -> dict:
    """VM visée par une route d'administration : dans le périmètre de la clé."""
    if not 1 <= vmid <= MAX_VMID or not admin_allows(admin, vmid):
        log.warning(f"ip={get_ip(request)} key={admin['name']} vmid={vmid} auth=fail reason=vmid_not_allowed")
        raise HTTPException(403, "vmid not allowed")
    return build_policy(vmid)


# ============================
# OPÉRATIONS (communes aux CT et à l'administration)
# ============================


def _quota_detail(policy: dict, backups: list) -> dict:
    total_size = sum(b["size"] for b in backups)
    return {
        "count": len(backups),
        "max_backups": policy.get("max_backups", 0),
        "total_size_mb": round(total_size / 1024 / 1024, 2),
        "total_backups_size": policy.get("total_backups_size", 0),
    }


def _refuse(status: int, error: str, message: str, log_line: str, extra: dict = None):
    log.warning(log_line)
    raise HTTPException(status, detail={"error": error, "message": message, **(extra or {})})


def do_list(vmid: int, policy: dict) -> dict:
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

    result = dict(state)
    result.update(_quota_detail(policy, state["backups"]))
    result["quota"] = {
        "max_backups": policy.get("max_backups", 0),
        "total_backups_size": policy.get("total_backups_size", 0),
    }
    return result


def do_status(vmid: int) -> dict:
    state = load(vmid)
    jobs = state.get("jobs", {})
    return {
        "job": jobs.get("current"),
        "last": jobs.get("last"),
        "backups": state.get("backups", []),
    }


def _queue(vmid: int, job: dict, who: str, policy: dict):
    if not enqueue(job):
        _refuse(
            409, "job_in_progress",
            "Un job est déjà en file ou en cours pour cette VM. Attendez sa fin.",
            f"{who} vmid={vmid} action={job['action']} status=rejected reason=job_in_progress",
            _quota_detail(policy, load(vmid).get("backups", [])),
        )
    file = f" file={job['backup_id']}" if "backup_id" in job else ""
    log.info(f"{who} vmid={vmid} action={job['action']} status=queued{file}")
    return {"status": "queued"}


def do_create(vmid: int, policy: dict, who: str) -> dict:
    backups = load(vmid).get("backups", [])
    detail = _quota_detail(policy, backups)
    max_backups = detail["max_backups"]
    total_size = sum(b["size"] for b in backups)
    limit_mb = detail["total_backups_size"]

    if max_backups > 0 and detail["count"] >= max_backups:
        _refuse(
            409, "quota_backups", "Quota de backups atteint. Supprimez une backup avant.",
            f"{who} vmid={vmid} action=create status=rejected reason=quota count={detail['count']} max={max_backups}",
            detail,
        )

    if limit_mb > 0 and total_size >= limit_mb * 1024 * 1024:
        _refuse(
            409, "quota_size",
            "Quota de taille totale des backups atteint. Supprimez une backup avant.",
            f"{who} vmid={vmid} action=create status=rejected reason=size_quota total_size={total_size} limit={limit_mb * 1024 * 1024}",
            detail,
        )

    return _queue(vmid, {"vmid": vmid, "action": "create"}, who, policy)


def _check_file(vmid: int, file: str):
    if not validate_bid(file, vmid):
        raise HTTPException(400, "backup_id invalide")


def do_delete(vmid: int, file: str, policy: dict, who: str) -> dict:
    _check_file(vmid, file)
    return _queue(vmid, {"vmid": vmid, "action": "delete", "backup_id": file}, who, policy)


def do_restore(vmid: int, file: str, policy: dict, who: str) -> dict:
    _check_file(vmid, file)
    return _queue(vmid, {"vmid": vmid, "action": "restore", "backup_id": file}, who, policy)


# ============================
# ROUTES DES VM (clé de la VM)
# ============================


@app.get("/backups")
def list_backups(request: Request, key_data: dict = Depends(auth_read)):
    vmid = key_data["vmid"]
    log.info(f"ip={get_ip(request)} vmid={vmid} action=list")
    return do_list(vmid, key_data)


@app.get("/backups/status")
def status(request: Request, key_data: dict = Depends(auth_read)):
    vmid = key_data["vmid"]
    log.info(f"ip={get_ip(request)} vmid={vmid} action=status")
    return do_status(vmid)


@app.post("/backups")
def create_backup(request: Request, key_data: dict = Depends(auth_write)):
    return do_create(key_data["vmid"], key_data, f"ip={get_ip(request)}")


@app.delete("/backups/{file}")
def delete_backup(file: str, request: Request, key_data: dict = Depends(auth_write)):
    return do_delete(key_data["vmid"], file, key_data, f"ip={get_ip(request)}")


@app.post("/backups/{file}/restore")
def restore_backup(file: str, request: Request, key_data: dict = Depends(auth_write)):
    return do_restore(key_data["vmid"], file, key_data, f"ip={get_ip(request)}")


# ============================
# ROUTES D'ADMINISTRATION (clé admin:<nom>, sans cooldown)
# ============================


def _who(request: Request, admin: dict) -> str:
    return f"ip={get_ip(request)} key={admin['name']}"


@app.get("/admin/whoami")
def admin_whoami(admin: dict = Depends(auth_admin)):
    return {
        "key": admin["name"],
        "vmids": [f"{low}-{high}" if low != high else str(low) for low, high in admin["vmids"]],
    }


@app.get("/admin/vms/{vmid}/backups")
def admin_list(vmid: int, request: Request, admin: dict = Depends(auth_admin)):
    policy = admin_vm(vmid, request, admin)
    log.info(f"{_who(request, admin)} vmid={vmid} action=list")
    return do_list(vmid, policy)


@app.get("/admin/vms/{vmid}/backups/status")
def admin_status(vmid: int, request: Request, admin: dict = Depends(auth_admin)):
    admin_vm(vmid, request, admin)
    log.info(f"{_who(request, admin)} vmid={vmid} action=status")
    return do_status(vmid)


@app.post("/admin/vms/{vmid}/backups")
def admin_create(vmid: int, request: Request, admin: dict = Depends(auth_admin)):
    policy = admin_vm(vmid, request, admin)
    return do_create(vmid, policy, _who(request, admin))


@app.delete("/admin/vms/{vmid}/backups")
def admin_purge(vmid: int, request: Request, admin: dict = Depends(auth_admin)):
    """Toutes les sauvegardes de la VM, en un job : le portail l'appelle quand il
    supprime un CT, avant que son VMID soit redonné."""
    policy = admin_vm(vmid, request, admin)
    return _queue(vmid, {"vmid": vmid, "action": "purge"}, _who(request, admin), policy)


@app.delete("/admin/vms/{vmid}/backups/{file}")
def admin_delete(vmid: int, file: str, request: Request, admin: dict = Depends(auth_admin)):
    policy = admin_vm(vmid, request, admin)
    return do_delete(vmid, file, policy, _who(request, admin))


@app.post("/admin/vms/{vmid}/backups/{file}/restore")
def admin_restore(vmid: int, file: str, request: Request, admin: dict = Depends(auth_admin)):
    policy = admin_vm(vmid, request, admin)
    return do_restore(vmid, file, policy, _who(request, admin))


def _policy_view(vmid: int) -> dict:
    policy = build_policy(vmid)
    return {
        "vmid": vmid,
        "effective": {field: policy.get(field, 0) for field in POLICY_FIELDS},
        "override": {
            k: v for k, v in build_override(vmid).items() if k in POLICY_FIELDS
        },
    }


def build_override(vmid: int) -> dict:
    return dict(load_config().get("overrides", {}).get(str(vmid), {}))


@app.get("/admin/vms/{vmid}/policy")
def admin_get_policy(vmid: int, request: Request, admin: dict = Depends(auth_admin)):
    admin_vm(vmid, request, admin)
    return _policy_view(vmid)


@app.put("/admin/vms/{vmid}/policy")
async def admin_set_policy(vmid: int, request: Request, admin: dict = Depends(auth_admin)):
    """Corps : {"max_backups": 3, "total_backups_size": 0, "cooldown": null}.
    Entier >= 0 pour fixer le réglage propre à la VM, null pour revenir au
    réglage par défaut. Seuls ces trois champs sont acceptés."""
    admin_vm(vmid, request, admin)
    try:
        changes = await request.json()
    except ValueError:
        raise HTTPException(400, "corps JSON invalide")
    if not isinstance(changes, dict) or not changes:
        raise HTTPException(400, "objet JSON non vide attendu")
    for field, value in changes.items():
        if field not in POLICY_FIELDS:
            raise HTTPException(400, f"champ non modifiable : {field}")
        if value is not None and (type(value) is not int or value < 0):
            raise HTTPException(400, f"{field} : entier positif ou null attendu")

    set_override(vmid, changes)
    log.info(f"{_who(request, admin)} vmid={vmid} action=set_policy changes={changes}")
    return _policy_view(vmid)
