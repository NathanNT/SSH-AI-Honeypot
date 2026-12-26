# Installation

## Prérequis

- Python 3.11 ou plus récent, ou Docker avec Compose.
- Aucune clé n'est nécessaire pour commencer. Une clé de modèle améliore les réponses.

## Avec Python

```bash
python -m venv .venv
. .venv/bin/activate            # Windows : .venv\Scripts\Activate.ps1
pip install .                   # avec options : pip install ".[intel,geoip]", voir plus bas
cp .env.example .env
ssh-ai-honeypot check-config    # vérifie .env et liste les modèles utilisables
```

| Option | Ajoute |
|---|---|
| `intel` | l'export STIX 2.1 des campagnes |
| `geoip` | les lieux, à partir d'une base que vous fournissez |
| `director` | [le directeur](director.md) |

L'image Docker contient les trois. Le tableau de bord s'ouvre en français ; `HONEY_DASH_LANG=en` dans `.env` le passe en anglais.

Le leurre et le tableau de bord sont deux processus séparés qui partagent une base :

```bash
ssh-ai-honeypot serve
ssh-ai-honeypot dashboard
```

Sans `HONEY_DASH_PASSWORD_HASH`, le tableau de bord affiche un mot de passe aléatoire à chaque démarrage.
Pour choisir le vôtre, lancez `ssh-ai-honeypot hash-password` et copiez la ligne affichée dans `.env`.

## Avec Docker

```bash
cp .env.example .env
docker build -t ssh-ai-honeypot:3 .
docker run --rm -it ssh-ai-honeypot:3 hash-password   # copiez la ligne affichée dans .env
docker compose up -d
```

`docker compose` refuse de démarrer tant que `HONEY_DASH_PASSWORD_HASH` est vide.

Les conteneurs tournent avec un utilisateur sans privilège, un système en lecture seule et aucune
capacité. L'image ne contient ni fichier `.env` ni clé. Le conteneur du tableau de bord ne reçoit pas
les clés des fournisseurs.

Les fichiers envoyés par les visiteurs vont dans un volume à part, `quarantine`, que le tableau de bord ne voit pas. Les
alertes tournent dans leur propre conteneur, lancé avec `docker compose --profile alerts up -d`.

## Commandes

| Commande | Usage |
|---|---|
| `serve` | lancer le leurre |
| `dashboard` | lancer le tableau de bord |
| `check-config` | vérifier les réglages |
| `models` | lancer le courtier des modèles, seul processus à connaître les clés : voir [plus bas](#garder-les-clés-à-part) |
| `check-prod` | vérifier que cet endroit est prêt pour la mise en ligne, puis s'arrêter ; le code de sortie n'est 0 que si chaque point tient |
| `director run` | préparer le décor en coulisses (`relay`, `box`, `check-box`, `list`, `withdraw`) |
| `check-isolation` | tester l'isolation de la VM, puis s'arrêter |
| `hash-password` | créer le mot de passe du tableau de bord |
| `demo` / `demo --remove` | ajouter ou supprimer des sessions inventées |
| `report <session>` | afficher un rapport (`--format text`, `json` ou `md`) |
| `forget <ip>` | effacer toutes les sessions d'une adresse, dans cette base seulement |
| `clean-logs <dossier>` | effacer une adresse (`--ip`) ou les vieilles lignes (`--days`) des journaux de Cowrie et Beelzebub |
| `purge` | appliquer la durée de conservation maintenant |
| `files list` | lister les fichiers envoyés par les visiteurs (`extract <SHA-256> --to <fichier>` : voir [fichiers reçus](captures.md)) |
| `alerts run` | envoyer des alertes sur Discord ou Telegram (`test` : un message d'essai) |
| `collect` | recevoir les événements des capteurs distants |
| `forward` | envoyer les événements de ce capteur |
| `sensor add <nom>` | déclarer un capteur (`list`, `disable`) |
| `world seed` | créer le secret de l'entreprise (`show`, `render`) |
| `campaign <id>` | exporter une campagne (`--format md`, `stix` ou `sigma`) |
| `simulate actors` | mesurer les analyses sur des visiteurs inventés (ou `models`) |

## Garder les clés à part

En ligne, le processus qui reçoit des inconnus ne doit pas connaître vos clés de fournisseur. Lancez-en un second, le
courtier, qui les connaît :

1. Donnez-lui `HONEY_AI_MODELS`, les clés, les plafonds de dépense et l'identité de la machine (`HONEY_HOSTNAME`,
   `HONEY_DOMAIN`, `HONEY_SYSTEM_PROMPT`, et `HONEY_WORLD_HOST` si vous l'avez changé ; jamais `HONEY_WORLD_SEED`). Lancez-le avec `ssh-ai-honeypot models`.
2. Donnez au leurre les mêmes réglages sans les clés, et `HONEY_MODELS_URL`. Il refuse de démarrer s'il trouve une clé.
3. Donnez aux deux le même `HONEY_MODELS_SECRET`, long et tiré au hasard.

Le courtier a besoin d'une sortie vers les fournisseurs ; le leurre n'en a alors plus besoin. Il tient ses comptes dans
`models.db`, à côté de `HONEY_DB_PATH`. Si les deux décrivent des machines différentes, le courtier refuse et le visiteur
voit des erreurs ordinaires.

## Exposer le leurre

Tout écoute sur localhost par défaut. Avant de changer cela, lisez les
[notes de sécurité et de droit](security-legal.md), puis suivez [production](production.md), qui va plus loin que ce résumé :

1. Utilisez une machine qui ne contient rien d'autre, sur un réseau qui ne peut pas joindre le vôtre.
2. Déplacez votre propre serveur SSH sur un autre port, réservé à votre adresse.
3. N'autorisez le trafic sortant que vers votre fournisseur de modèle, et vers Discord ou Telegram si vous utilisez les
   [alertes](captures.md#alertes).
4. Renvoyez le port 22 vers le port 2222 du leurre par une règle de pare-feu, pour qu'il ne tourne jamais
   en root. Par exemple, avec nftables :
   `nft add rule ip nat prerouting tcp dport 22 redirect to :2222`
5. Réglez `HONEY_HOST=0.0.0.0` (Python) ou `HONEY_PUBLISH=0.0.0.0` (Docker).
6. N'exposez jamais le tableau de bord. Passez par un tunnel :
   `ssh -p <port d'administration> -L 8787:127.0.0.1:8787 vous@serveur`

## Venir de la version 1

Le code a été réécrit. `HONEY_HOST` vaut désormais localhost par défaut, la base remplace les fichiers
`logs/*.log`, et `HONEY_HOSTKEY`, `HONEY_LOG_DIR`, `HONEY_LOG_PATH` et `HONEY_LOG_AUTH_PATH` n'existent
plus. `OPENAI_MODEL` fonctionne encore ; `HONEY_AI_MODELS` le remplace. De nouvelles clés d'hôte sont
créées dans `data/hostkeys`.
