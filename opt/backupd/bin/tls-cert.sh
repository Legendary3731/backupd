#!/bin/bash
# Certificat TLS de l'API BackupD : auto-signé, épinglé par les clients.
#
#   tls-cert.sh <ip> [--renouveler]
#
# Crée la clé et le certificat dans $TLS_DIR (clé lisible par root seul), puis
# publie le certificat dans $PUBLISH_DIR (/srv/scripts, monté en lecture seule
# dans les CT sous /mnt/scripts) : backupctl le prend comme seule autorité.
# Relançable : un certificat en place est gardé s'il couvre déjà <ip>, sauf
# avec --renouveler. Les clés privées ne quittent jamais le nœud.
set -euo pipefail

TLS_DIR="${TLS_DIR:-/opt/backupd/tls}"
PUBLISH_DIR="${PUBLISH_DIR:-/srv/scripts}"
DAYS="${DAYS:-1825}"

die() { echo "❌ $1" >&2; exit 1; }

# Fichiers lus par le service, qui tourne sous le compte « backupd » (s'il existe).
au_service() { if id backupd >/dev/null 2>&1; then chown backupd:backupd "$@"; fi; }

[ "$#" -ge 1 ] || die "Usage : $0 <ip> [--renouveler]"
IP="$1"
RENEW="${2:-}"
[[ "$IP" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || die "Adresse IPv4 attendue : $IP"
[ -z "$RENEW" ] || [ "$RENEW" = "--renouveler" ] || die "Option inconnue : $RENEW"

KEY="$TLS_DIR/backupd.key"
CRT="$TLS_DIR/backupd.crt"

covers_ip() {
  openssl x509 -in "$CRT" -noout -ext subjectAltName 2>/dev/null | grep -q "IP Address:$IP\$\|IP Address:$IP,"
}

mkdir -p "$TLS_DIR" "$PUBLISH_DIR"
chmod 700 "$TLS_DIR"

if [ -f "$KEY" ] && [ -f "$CRT" ] && [ -z "$RENEW" ] && covers_ip; then
  echo "▶ Certificat en place gardé (couvre $IP)"
else
  tmp=$(mktemp -d "$TLS_DIR/.new.XXXXXX")
  (
    umask 077
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout "$tmp/backupd.key" -out "$tmp/backupd.crt" -days "$DAYS" \
      -subj "/CN=BackupD $IP" -addext "subjectAltName=IP:$IP"
  )
  chmod 600 "$tmp/backupd.key"
  chmod 644 "$tmp/backupd.crt"
  mv -f "$tmp/backupd.key" "$KEY"
  mv -f "$tmp/backupd.crt" "$CRT"
  rmdir "$tmp"
  echo "✅ Certificat créé pour $IP ($DAYS jours)"
fi

# Clé privée lue par le service (compte backupd).
au_service -R "$TLS_DIR"
install -m 644 "$CRT" "$PUBLISH_DIR/backupd.crt"

openssl x509 -in "$CRT" -noout -enddate
openssl x509 -in "$CRT" -noout -fingerprint -sha256
