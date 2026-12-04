"""Client de l'API Proxmox, par un token au moindre privilège.

BackupD ne lance plus `vzdump`, `pct` ni `qm` (réservés à root) : il passe par
l'API, avec un token limité au pool et au stockage de sauvegarde. Proxmox fait
alors lui-même respecter ce périmètre, même si BackupD était compromis.

Réglages (service systemd) :
  BACKUPD_PVE_URL         https://127.0.0.1:8006 par défaut
  BACKUPD_PVE_CA          AC qui a signé le certificat de pveproxy (copie de
                          /etc/pve/pve-root-ca.pem, illisible hors www-data)
  BACKUPD_PVE_TOKEN_ID    ex. backupd@pve!worker
  BACKUPD_PVE_TOKEN_FILE  fichier qui contient le secret du token (600)
  BACKUPD_PVE_NODE        nom du nœud, par défaut le nom de la machine
"""

import json
import os
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request


class PveError(RuntimeError):
    pass


class Pve:
    def __init__(self, url: str, token_id: str, secret: str, cafile: str | None, node: str):
        self.url = url.rstrip("/")
        self.node = node
        self._auth = f"PVEAPIToken={token_id}={secret}"
        self._ctx = ssl.create_default_context(cafile=cafile)
        # L'AC de Proxmox (pve-root-ca.pem) n'a pas d'extension keyUsage : Python 3.13
        # la refuse en mode strict (VERIFY_X509_STRICT, actif par défaut). La chaîne et
        # le nom restent vérifiés contre cette seule AC.
        self._ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)

    @classmethod
    def from_env(cls) -> "Pve":
        token_id = os.environ.get("BACKUPD_PVE_TOKEN_ID")
        token_file = os.environ.get("BACKUPD_PVE_TOKEN_FILE")
        if not token_id or not token_file:
            raise PveError("token Proxmox non réglé (BACKUPD_PVE_TOKEN_ID, BACKUPD_PVE_TOKEN_FILE)")
        with open(token_file) as f:
            secret = f.read().strip()
        return cls(
            os.environ.get("BACKUPD_PVE_URL", "https://127.0.0.1:8006"),
            token_id,
            secret,
            os.environ.get("BACKUPD_PVE_CA") or None,
            os.environ.get("BACKUPD_PVE_NODE") or socket.gethostname(),
        )

    # ------------------------------------------------------------------ HTTP

    def request(self, method: str, path: str, params: dict | None = None):
        """Appel de l'API ; renvoie le champ `data` de la réponse."""
        params = {k: v for k, v in (params or {}).items() if v is not None}
        url = f"{self.url}/api2/json{path}"
        body = None
        if method in ("GET", "DELETE"):
            if params:
                url += "?" + urllib.parse.urlencode(params)
        else:
            body = urllib.parse.urlencode(params).encode()
        req = urllib.request.Request(url, data=body, method=method, headers={"Authorization": self._auth})
        try:
            with urllib.request.urlopen(req, context=self._ctx, timeout=60) as r:
                return json.loads(r.read() or b"{}").get("data")
        except urllib.error.HTTPError as e:
            detail = e.read().decode(errors="replace")[:300]
            raise PveError(f"{method} {path} : HTTP {e.code} {e.reason} {detail}".strip()) from None

    # ----------------------------------------------------------------- Tâches

    def task_status(self, upid: str) -> dict:
        return self.request("GET", f"/nodes/{self.node}/tasks/{urllib.parse.quote(upid, safe='')}/status")

    def task_log(self, upid: str, start: int = 0) -> list[str]:
        lines = self.request(
            "GET", f"/nodes/{self.node}/tasks/{urllib.parse.quote(upid, safe='')}/log",
            {"start": start, "limit": 500},
        ) or []
        return [line.get("t", "") for line in lines]

    def wait(self, upid, on_line=None, poll: float = 2.0, timeout: float = 6 * 3600):
        """Attend la fin d'une tâche Proxmox ; `on_line` reçoit chaque ligne de
        son journal. Échec de la tâche : PveError avec son statut de sortie."""
        if not upid:  # appel synchrone, sans tâche
            return
        seen = 0
        deadline = time.monotonic() + timeout
        while True:
            status = self.task_status(upid)
            if on_line:
                for line in self.task_log(upid, seen):
                    seen += 1
                    on_line(line)
            if status.get("status") == "stopped":
                if status.get("exitstatus") != "OK":
                    raise PveError(f"tâche {status.get('type')} en échec : {status.get('exitstatus')}")
                return
            if time.monotonic() > deadline:
                raise PveError(f"tâche {upid} non terminée")
            time.sleep(poll)

    # --------------------------------------------------------------- Invités

    def resources(self) -> list[dict]:
        """Invités visibles par le token (ceux sur lesquels il a VM.Audit)."""
        return self.request("GET", "/cluster/resources", {"type": "vm"}) or []

    def guest(self, vmid: int) -> dict | None:
        return next((r for r in self.resources() if r.get("vmid") == vmid), None)

    def status(self, kind: str, vmid: int) -> str:
        return self.request("GET", f"/nodes/{self.node}/{kind}/{vmid}/status/current")["status"]

    def power(self, kind: str, vmid: int, action: str):
        self.wait(self.request("POST", f"/nodes/{self.node}/{kind}/{vmid}/status/{action}"))

    # ----------------------------------------------------------- Sauvegardes

    def vzdump(self, vmid: int, storage: str) -> str:
        return self.request(
            "POST", f"/nodes/{self.node}/vzdump",
            {"vmid": vmid, "mode": "snapshot", "compress": "zstd", "storage": storage},
        )

    def extract_config(self, volid: str) -> str:
        return self.request("GET", f"/nodes/{self.node}/vzdump/extractconfig", {"volume": volid}) or ""

    def backups(self, storage: str, vmid: int) -> list[str]:
        """Volumes de sauvegarde de la VM sur le stockage."""
        content = self.request(
            "GET", f"/nodes/{self.node}/storage/{storage}/content", {"content": "backup", "vmid": vmid},
        ) or []
        return [c["volid"] for c in content if c.get("vmid") == vmid]

    def delete_volume(self, storage: str, volid: str):
        """Supprime une sauvegarde (Proxmox retire aussi ses .log et .notes)."""
        self.wait(self.request(
            "DELETE", f"/nodes/{self.node}/storage/{storage}/content/{urllib.parse.quote(volid, safe='')}",
        ))

    def restore(self, kind: str, vmid: int, volid: str, storage: str, pool: str | None, live: bool = False):
        params = {"vmid": vmid, "storage": storage, "force": 1, "unique": 0, "pool": pool}
        if kind == "lxc":
            params.update(ostemplate=volid, restore=1)
        else:
            params.update(archive=volid)
            if live:
                params["live-restore"] = 1
        self.wait(self.request("POST", f"/nodes/{self.node}/{kind}", params))


if __name__ == "__main__":
    # Vérification à l'installation (sous le compte du service, mêmes variables) :
    # les invités visibles par le token, qui doivent être ceux du pool seulement.
    visibles = sorted((r["vmid"], r.get("pool") or "-") for r in Pve.from_env().resources())
    for vmid, pool in visibles:
        print(f"{vmid} pool={pool}")
