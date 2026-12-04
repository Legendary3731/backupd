#!/bin/bash
# Clés d'administration de BackupD (API /admin, utilisée par le portail).
#
#   admin-key.sh creer    <nom> <réseaux> <vmids> [fichier]
#   admin-key.sh revoquer <nom>
#   admin-key.sh lister
#
#   <réseaux> : CIDR séparés par des virgules, ex. 172.1.20.125/32
#   <vmids>   : plages séparées par des virgules, ex. 200-201,1000-1001,2000-2999
#   [fichier] : où écrire le secret (défaut /root/backupd-admin-<nom>.key, mode 600)
#
# Le secret n'est jamais affiché : il est généré ici, rangé dans
# admin_keys.json et écrit dans [fichier], à transmettre au client sans
# passer par l'écran. « creer » sur un nom existant remplace sa clé.
set -euo pipefail

CONFIG_DIR="${BACKUPD_CONFIG_DIR:-/opt/backupd/config}"
export ADMIN_KEYS_FILE="$CONFIG_DIR/admin_keys.json"
LOG_FILE="${BACKUPD_LOG_DIR:-/var/log/backupd}/keys.log"

die() { echo "❌ $1" >&2; exit 1; }

# Fichiers lus par le service, qui tourne sous le compte « backupd » (s'il existe).
au_service() { if id backupd >/dev/null 2>&1; then chown backupd:backupd "$@"; fi; }

action="${1:-}"
case "$action" in
  creer)
    [ "$#" -ge 4 ] || die "Usage : $0 creer <nom> <réseaux> <vmids> [fichier]"
    nom="$2"; reseaux="$3"; vmids="$4"; sortie="${5:-/root/backupd-admin-$2.key}"
    ;;
  revoquer)
    [ "$#" -eq 2 ] || die "Usage : $0 revoquer <nom>"
    nom="$2"; reseaux=""; vmids=""; sortie=""
    ;;
  lister)
    nom=""; reseaux=""; vmids=""; sortie=""
    ;;
  *)
    die "Usage : $0 creer|revoquer|lister ..."
    ;;
esac

mkdir -p "$CONFIG_DIR" "$(dirname "$LOG_FILE")"

python3 - "$action" "$nom" "$reseaux" "$vmids" "$sortie" <<'PY'
import datetime, ipaddress, json, os, re, secrets, sys

action, name, networks, vmids, out = sys.argv[1:6]
path = os.environ["ADMIN_KEYS_FILE"]

def fail(msg):
    print(f"❌ {msg}", file=sys.stderr)
    sys.exit(1)

try:
    with open(path) as f:
        keys = json.load(f)
except FileNotFoundError:
    keys = {}

def save():
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(keys, f, indent=2)
    os.replace(tmp, path)

if action == "lister":
    for n, e in sorted(keys.items()):
        print(f"admin:{n}  réseaux={','.join(e.get('allowed_networks', []))}  "
              f"vmids={','.join(e.get('vmids', []))}  créée={e.get('generated_at', '?')}")
    sys.exit(0)

if not re.fullmatch(r"[a-z][a-z0-9_-]{1,31}", name):
    fail(f"nom invalide : {name!r} (minuscules, chiffres, _ et -)")

if action == "revoquer":
    if keys.pop(name, None) is None:
        fail(f"admin:{name} n'existe pas")
    save()
    print(f"✅ admin:{name} révoquée")
    sys.exit(0)

nets = [n.strip() for n in networks.split(",") if n.strip()]
if not nets:
    fail("au moins un réseau source est exigé")
for n in nets:
    try:
        ipaddress.ip_network(n, strict=True)
    except ValueError:
        fail(f"réseau invalide : {n!r}")

ranges = [r.strip() for r in vmids.split(",") if r.strip()]
if not ranges:
    fail("au moins une plage de VMID est exigée")
for r in ranges:
    m = re.fullmatch(r"([0-9]{1,9})(?:-([0-9]{1,9}))?", r)
    if not m or int(m.group(1)) > int(m.group(2) or m.group(1)):
        fail(f"plage de VMID invalide : {r!r}")

secret = "backupd_admin_" + secrets.token_hex(64)
fd = os.open(out, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
with os.fdopen(fd, "w") as f:
    f.write(secret + "\n")

keys[name] = {
    "key": secret,
    "allowed_networks": nets,
    "vmids": ranges,
    "generated_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
}
save()
print(f"✅ admin:{name} créée ; secret écrit dans {out} (600), non affiché")
PY

if [ "$action" != "lister" ]; then
  au_service "$ADMIN_KEYS_FILE"
  echo "$(date '+%Y-%m-%d %H:%M:%S') | key=admin:$nom action=$action" >> "$LOG_FILE"
fi
