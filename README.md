# BackupD - Service de Backup pour Proxmox VE

BackupD est un service daemon léger écrit en Python utilisant FastAPI pour gérer les backups automatiques des machines virtuelles (VM) et conteneurs (LXC) sur un cluster Proxmox VE. Il fournit une API REST sécurisée pour déclencher des backups à distance, avec authentification HMAC, protection contre les attaques par rejeu, et gestion des quotas de backups.

## Fonctionnalités

- **API REST sécurisée** : Authentification basée sur des clés HMAC avec protection contre les attaques par rejeu (nonces) et timestamps.
- **Gestion des backups** : Création, liste et suppression automatique des anciens backups selon des quotas configurables.
- **Support Proxmox** : tout passe par l'API de Proxmox (sauvegarde, restauration, suppression), avec un token limité au pool des VM gérées et au stockage de sauvegarde. Le service tourne sous un compte sans privilège, jamais en root.
- **Logging structuré** : Logs détaillés pour le débogage et la surveillance.
- **Service système** : Installation en tant que service systemd pour un démarrage automatique.
- **Configuration flexible** : Paramètres par défaut et overrides par VM.

## Prérequis

- Proxmox VE installé et configuré.
- Python 3.8+ avec pip.
- Accès root pour l'installation du service (pas pour son fonctionnement : voir « Compte limité »).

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
   Le script crée une clé ECDSA P-256 et un certificat auto-signé de 5 ans dans `/opt/backupd/tls/` (clé lisible par le seul compte du service, `backupd`). Il publie le certificat dans `/srv/scripts/backupd.crt`. Relancé, il garde le certificat en place s'il couvre déjà l'adresse ; `--renouveler` en force un nouveau.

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
- `schedule` : rythme des sauvegardes planifiées, `none` (défaut), `daily` ou `weekly`. Réglable par VM dans `overrides` (ou par l'API d'administration).
- `schedule_at` : heure des créneaux, heure locale du nœud (défaut `02:00`). `schedule_weekday` : jour du rythme hebdomadaire, 0 = lundi … 6 = dimanche (défaut 6). Ces deux réglages ne valent que dans `defaults`.
- `overrides` : Permet de modifier les valeurs par défaut de certaines VM
    `id`: {
        `valeur`: nouvelle_valeur
    }


### keys.json
Contient les clés HMAC de chaque VM, indexées par VMID (l'identifiant de clé). Généré par `keygen.sh`.

## Utilisation

### API Endpoints

Toutes les requêtes portent les en-têtes d'authentification décrits plus bas. Seule la modification de la politique a un corps.

| Méthode et chemin | Action |
|---|---|
| `GET /backups` | Lister les backups de la VM et son quota |
| `GET /backups/status` | Job en cours (`job`) et résultat du dernier (`last` : `done`, `error` ou `interrupted`, avec le message) |
| `POST /backups` | Créer une backup (mise en file) |
| `POST /backups/{fichier}/restore` | Restaurer une backup (mise en file) |
| `DELETE /backups/{fichier}` | Supprimer une backup (mise en file) |

Les actions qui modifient (`POST`, `DELETE`) sont soumises au `cooldown` de la VM (`429` sinon). Une VM n'a qu'un job à la fois, en file ou en cours (`409 job_in_progress` sinon). Un job interrompu par un arrêt du service est noté `interrupted` au redémarrage et ne bloque pas la VM.

### API d'administration

Pour un client qui gère plusieurs VM (le portail Provern). Elle utilise une clé `admin:<nom>`, rangée dans `config/admin_keys.json` et limitée à des réseaux sources et à des plages de VMID. La signature est la même que celle des VM, avec `X-Key-Id: admin:<nom>`. Une clé de VM est refusée sur ces routes, et une clé d'administration sur celles des VM.

| Méthode et chemin | Action |
|---|---|
| `GET /admin/whoami` | Nom de la clé et plages de VMID permises |
| `GET /admin/vms/{vmid}/backups` | Comme `GET /backups` pour cette VM |
| `GET /admin/vms/{vmid}/backups/status` | Comme `GET /backups/status` |
| `POST /admin/vms/{vmid}/backups` | Créer une backup |
| `POST /admin/vms/{vmid}/backups/{fichier}/restore` | Restaurer |
| `DELETE /admin/vms/{vmid}/backups/{fichier}` | Supprimer |
| `DELETE /admin/vms/{vmid}/backups` | Supprimer toutes les backups de la VM (avec leurs `.log` et `.notes`), en un job : appelé par le portail quand il supprime un CT, avant que son VMID soit redonné. Les réglages propres posés par l'API (`max_backups`, `total_backups_size`, `cooldown`, `schedule`) et le dernier créneau planifié sont oubliés ; `allowed_networks` reste |
| `GET /admin/vms/{vmid}/policy` | Réglages effectifs et réglages propres de la VM |
| `PUT /admin/vms/{vmid}/policy` | Corps JSON : `max_backups`, `total_backups_size`, `cooldown` (entier ≥ 0), `schedule` (`none`, `daily`, `weekly`). Une valeur fixe le réglage propre à la VM, `null` le retire |

- Une VM hors des plages de la clé : `403 vmid not allowed`.
- Pas de cooldown sur ces routes, puisque le client limite lui-même ses utilisateurs. Les quotas et la règle « un job à la fois » s'appliquent.
- `allowed_networks` ne se règle pas par l'API : c'est un réglage de sécurité, posé sur le nœud.
- Une restauration se fait par-dessus la VM (`force`), qui garde son pool ; une VM qui n'existe plus revient dans `BACKUPD_POOL`, seul endroit où le token peut la créer. Si la VM ne peut pas être lue, la restauration échoue avant tout arrêt.

Gestion des clés sur le nœud (le secret n'est jamais affiché, il est écrit dans un fichier en `600`) :

```
/opt/backupd/bin/admin-key.sh creer provern 172.1.20.125/32 200-201,2000-2999 /root/backupd-admin-provern.key
/opt/backupd/bin/admin-key.sh lister
/opt/backupd/bin/admin-key.sh revoquer provern
```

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

### Sauvegardes planifiées

Un planificateur tourne dans le service : toutes les minutes, il passe sur les VM que voit le token Proxmox (celles du pool, hors modèles) et met en file une sauvegarde pour chaque créneau échu et pas encore traité. La planification tourne sur le nœud, même si le client (le portail) est arrêté.

- Un créneau manqué (service ou nœud arrêté) est rattrapé une fois, au redémarrage. Une VM vue pour la première fois ne rattrape rien : son premier créneau est le suivant. Une VM qui disparaît, ou dont les sauvegardes sont purgées, perd son créneau : la nouvelle VM qui reprend son VMID est vue pour la première fois (sinon elle serait sauvegardée, donc verrouillée, juste après sa création).
- Une VM qui a déjà un job : nouvel essai au passage suivant. Un créneau pris est consommé même si la sauvegarde échoue (pas de relance en boucle ; l'échec est dans `last`).
- **Rotation** : après une sauvegarde planifiée, les plus anciennes sont supprimées tant que le quota de la VM (`max_backups`, `total_backups_size`) est dépassé ; la nouvelle est toujours gardée. Une sauvegarde manuelle, elle, reste refusée au-delà du quota.
- `GET /admin/vms/{vmid}/policy` rend le rythme effectif, la politique générale (`schedule.default`), l'heure et le prochain créneau (`schedule.next`). `status` rend `last_scheduled`, et le dernier job porte `scheduled` et `rotated`.
- `BACKUPD_SCHEDULER=0` désactive le planificateur.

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
| `BACKUPD_POOL` | vide (pool donné à une VM restaurée qui n'existe plus) |
| `BACKUPD_PVE_URL` | `https://127.0.0.1:8006` |
| `BACKUPD_PVE_CA` | AC du système (sur un nœud : copie de `/etc/pve/pve-root-ca.pem`) |
| `BACKUPD_PVE_TOKEN_ID` | aucun, ex. `backupd@pve!worker` |
| `BACKUPD_PVE_TOKEN_FILE` | aucun : fichier qui contient le secret du token |
| `BACKUPD_PVE_NODE` | nom de la machine |
| `BACKUPD_SCHEDULER` | `1` (`0` : planificateur désactivé) |

### Compte limité

BackupD tourne sous le compte système `backupd` et ne lance aucune commande Proxmox : `vzdump`, `pct` et `qm` exigent root, l'API non. Il appelle l'API avec un token dont Proxmox fait respecter le périmètre, même si le service était compromis :

| Chemin | Droits |
|---|---|
| `/pool/<pool>` | `VM.Audit`, `VM.Backup`, `VM.Allocate`, `VM.PowerMgmt`, `VM.Config.CPU`, `VM.Config.Memory`, `VM.Config.Disk`, `VM.Config.Network`, `VM.Config.Options` (restaurer, c'est recréer la configuration) |
| `/storage/<stockage de sauvegarde>` | `PVEDatastoreAdmin` : écrire et supprimer les sauvegardes, y compris celles d'une VM déjà supprimée (purge) |
| `/storage/<stockage des disques>` | `PVEDatastoreUser` : disques recréés à la restauration |
| `/sdn/zones/localnetwork/<pont>[/<vlan>]` | `PVESDNUser` : cartes réseau recréées à la restauration |

`python3 /opt/backupd/pve.py`, lancé sous le compte du service avec ses variables, liste les VM que le token voit : celles du pool seulement. Les scripts `bin/*.sh` (root) rendent au compte `backupd` les fichiers qu'ils écrivent. Limite : seuls les CT sont couverts par ces droits ; restaurer une VM QEMU demanderait aussi `VM.Config.HWType` et `VM.Config.CDROM`.

### Tests

```
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
pytest
```

### Dépendances : versions figées

`requirements.txt` et `requirements-dev.txt` sont générés : chaque installation prend exactement les mêmes versions, et la veille des dépendances de Garde (GitHub Action `garde-deps.yml`, posée et tenue à jour depuis VPS-Nathan) les confronte chaque jour aux failles connues (base OSV). Les dépendances voulues s'écrivent dans `requirements.in` (et `requirements-dev.in`), puis on régénère, pour le Python de Proxmox VE (Debian 12, Python 3.11) :

```
uv pip compile --python-version 3.11 --python-platform x86_64-unknown-linux-gnu requirements.in -o requirements.txt
uv pip compile --python-version 3.11 --python-platform x86_64-unknown-linux-gnu requirements-dev.in -o requirements-dev.txt
```

Mettre à jour une dépendance (faille signalée) : même commande avec `--upgrade-package <paquet>`, puis les tests.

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
- **scheduler.py** : Sauvegardes planifiées (créneaux, rattrapage).
- **pve.py** : Client de l'API Proxmox (token, tâches suivies jusqu'à leur fin).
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
