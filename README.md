# BackupD - Service de Backup pour Proxmox VE

BackupD est un service daemon léger écrit en Python utilisant FastAPI pour gérer les backups automatiques des machines virtuelles (VM) et conteneurs (LXC) sur un cluster Proxmox VE. Il fournit une API REST sécurisée pour déclencher des backups à distance, avec authentification HMAC, protection contre les attaques par rejeu, et gestion des quotas de backups.

## Fonctionnalités

- **API REST sécurisée** : Authentification basée sur des clés HMAC avec protection contre les attaques par rejeu (nonces) et timestamps.
- **Gestion des backups** : Création, liste et suppression automatique des anciens backups selon des quotas configurables.
- **Support Proxmox** : Intégration native avec les commandes `pvesm` et `qm` pour gérer les storages et les VMs/LXCs.
- **Logging structuré** : Logs détaillés pour le débogage et la surveillance.
- **Service système** : Installation en tant que service systemd pour un démarrage automatique.
- **Configuration flexible** : Paramètres par défaut et overrides par VM.

## Prérequis

- Proxmox VE installé et configuré.
- Python 3.8+ avec pip.
- Accès root pour l'installation du service.

## Installation

1. **Cloner ou copier les fichiers** dans `/opt/backupd` :
   ```
   sudo mkdir -p /opt/backupd
   sudo cp -r . /opt/backupd/
   ```

2. **Installer les dépendances Python :**
   ```
   cd /opt/backupd
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```

3. **Générer les clés :**
   Utilisez le script `bin/keygen.sh` pour générer des clés pour chaque VM :
   ```
   ./bin/keygen.sh <vmid>
   ```
   Cela met à jour `config/keys.json`.

4. **Configurer la rotation des clés :**
   Utilisez le script `/opt/backupd/bin/keycheck.sh` pour vérifier et renouveler régulièrement les clés :
   ```
   /opt/backupd/bin/keycheck.sh <retention>
   ```
   La rétention correspond au nombre de jours maximal de la clé.
   Elle sera automatiquement renouvelée une fois cette ancienneté dépassée via une tâche cron

5. **Configurer le service systemd :**
   Copiez le fichier de service :
   ```
   sudo cp etc/systemd/system/backupd.service /etc/systemd/system/
   sudo systemctl daemon-reload
   ```

6. **Configurez l'IP:port de votre API :**
    Dans mon cas, j'ai ajouté une IP sur le vmbr1 (réseau Proxmox local 192.168.254.0/24) pour que l'API soit accessible depuis 192.168.254.253:8080
    Votre IP:port est à configurer dans le `/etc/systemd/system/backupd.service` et dans le `/srv/script/backupd/backupctl`

   **Certificat TLS** de cette adresse (l'API n'est servie qu'en HTTPS) :
   ```
   /opt/backupd/bin/tls-cert.sh <ip>
   ```
   Le script crée une clé ECDSA P-256 et un certificat auto-signé de 5 ans dans `/opt/backupd/tls/` (clé lisible par root seul). Il publie le certificat dans `/srv/scripts/backupd.crt`. Relancé, il garde le certificat en place s'il couvre déjà l'adresse ; `--renouveler` en force un nouveau.

7. **Démarrer le service :**
   ```
   sudo systemctl enable backupd
   sudo systemctl start backupd
   ```

8. **Vérifier son état :**
    ```
   journalctl -u backupd -ef
    ```

## Configuration

### config.json
Définit les paramètres par défaut et les overrides par VMID :

```json
{
  "defaults": {
    "max_backups": 3,
    "total_backups_size": 0,
    "cooldown": 1
  },
  "overrides": {
    "100": {
      "max_backups": 3,
      "total_backups_size": 10000
    }
  }
}
```

- `max_backups` : Nombre maximum de backups à conserver (0 = illimité). La création est refusée si la limite serait dépassée.
- `total_backups_size` : Taille totale maximale des backups en MB (0 = illimité). La création est refusée si la limite serait dépassée.
- `cooldown` : Délai minimum en secondes entre deux backups pour la même VM.
- `allowed_networks` : Liste des CIDR autorisés pour accéder à l'API depuis cette VM. Si vide ou absent, aucune restriction réseau n'est appliquée. (simple IP (192.168.254.100) ou CIDR complet (192.168.254.0/24))
- `overrides` : Permet de modifier les valeurs par défaut de certaines VM
    `id`: {
        `valeur`: nouvelle_valeur
    }


### keys.json
Contient les clés HMAC de chaque VM, indexées par VMID (l'identifiant de clé). Généré par `keygen.sh`.

## Utilisation

### API Endpoints

Toutes les requêtes portent les en-têtes d'authentification décrits plus bas. Aucune n'a de corps.

| Méthode et chemin | Action |
|---|---|
| `GET /backups` | Lister les backups de la VM et son quota |
| `GET /backups/status` | Voir le job en cours |
| `POST /backups` | Créer une backup (mise en file) |
| `POST /backups/{fichier}/restore` | Restaurer une backup (mise en file) |
| `DELETE /backups/{fichier}` | Supprimer une backup (mise en file) |

Les actions qui modifient (`POST`, `DELETE`) sont soumises au `cooldown` de la VM (`429` sinon).

### Authentification

Chaque VM a une clé secrète (`keys.json`), identifiée par son VMID. **La clé ne circule jamais** : le client envoie son identifiant et une signature HMAC-SHA256 de la requête entière.

```
X-Key-Id: <vmid>
X-Timestamp: <horodatage Unix en secondes>
X-Nonce: <16 à 64 caractères [A-Za-z0-9_-], neuf à chaque requête>
X-Signature: <HMAC-SHA256 hexadécimal, en minuscules, de la chaîne canonique>
```

La chaîne canonique a huit lignes séparées par `\n`, sans retour à la ligne final :

```
BACKUPD-HMAC-SHA256
<vmid>
<MÉTHODE en majuscules>
<chemin, ex. /backups/vzdump-lxc-2001-….tar.zst/restore>
<paramètres tels qu'envoyés, sans « ? », ligne vide s'il n'y en a pas>
<horodatage, identique à X-Timestamp>
<nonce, identique à X-Nonce>
<SHA-256 hexadécimal du corps brut (corps vide : e3b0c442…b855)>
```

Le serveur vérifie, dans cet ordre : clé connue, réseau autorisé (`allowed_networks`), horodatage à 60 s près, signature, puis nonce jamais vu pour cette clé. Un nonce n'est consommé que par une requête correctement signée. Il est gardé 120 s, assez pour couvrir toute la fenêtre d'acceptation de l'horodatage.

Refus (`403`, champ `detail`) : `missing key`, `invalid key`, `network restricted`, `invalid ip`, `timestamp`, `signature`, `replay`.

**Vecteur de référence** pour vérifier un client : clé `backup_0123456789abcdef`, `POST /backups` sans paramètres ni corps, VMID `2001`, horodatage `1764835200`, nonce `0123456789abcdef0123456789abcdef` donnent la signature `7efcb1d177c07167124c130dde7a150005ab68ae85e79921068e459344ba4baf` (testé dans `tests/test_vecteur.py`).

**Adresse du client** : l'adresse vérifiée est celle de la connexion. `X-Forwarded-For` n'est lu que si la connexion vient d'un relais déclaré dans `BACKUPD_TRUSTED_PROXIES` (CIDR séparés par des virgules, vide par défaut). Sinon, n'importe qui pourrait forger cet en-tête.

### Variables d'environnement

| Variable | Défaut |
|---|---|
| `BACKUPD_STORAGE` | `local` |
| `BACKUPD_DUMP_DIR` | `/var/lib/vz/dump` |
| `BACKUPD_CONFIG_DIR` | `/opt/backupd/config` |
| `BACKUPD_STATE_DIR` | `/var/lib/backupd/state` |
| `BACKUPD_NONCE_DIR` | `/var/lib/backupd/nonces` |
| `BACKUPD_LOG_DIR` | `/var/log/backupd` |
| `BACKUPD_TRUSTED_PROXIES` | vide |

### Tests

```
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
pytest
```

### Script client
Le script `backupctl` se trouve dans `/srv/scripts/backupd/backupctl` sur l'hôte. Il doit être rendu disponible dans la VM/CT (par exemple via un montage dans `/mnt/scripts`) et la clé d'accès et son identifiant doivent être placés dans `/etc/backupctl/credentials` (`XKEY=<clé>` et `XKEY_ID=<vmid>`, écrits par `keygen.sh`).

`backupctl` ne parle qu'en HTTPS (TLS 1.2 au moins). Il n'accepte qu'un seul certificat, celui publié à côté de lui (`/mnt/scripts/backupd.crt`), et ignore les autorités du système. On peut changer l'adresse avec `BACKUPD_API` et le certificat avec `BACKUPD_CACERT`. Après un renouvellement, les CT voient le nouveau certificat aussitôt, par le montage.

Exemple d'utilisation depuis la VM :
```
backupctl list
backupctl status
backupctl create
backupctl delete
backupctl restore
```

### Logs
Les logs sont stockés dans `/var/log/backupd/`. Consultez-les pour le débogage.
```
tail -f /var/log/backupd/api.log
tail -f /var/log/backupd/worker.log
tail -f /var/log/backupd/keys.log
```

## Architecture

- **main.py** : API FastAPI principale.
- **worker.py** : Traitement asynchrone des jobs de backup.
- **security.py** : Fonctions d'authentification et sécurité.
- **state.py** : Gestion de l'état persistant des backups.
- **logger.py** : Configuration du logging.

## Sécurité

- Authentification HMAC pour chaque requête.
- Protection contre les attaques par rejeu via nonces.
- Validation des timestamps pour éviter les attaques temporelles.
- Cooldown configurable pour limiter la fréquence des backups.

### Gestion des clés
- Les clés sont générées avec `keygen.sh` et stockées dans `config/keys.json`.
- Utilisez `keycheck.sh` pour vérifier l'expiration et renouveler automatiquement les clés.