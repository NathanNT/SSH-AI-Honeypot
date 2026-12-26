# Plusieurs leurres, une console

Un seul leurre SSH ne voit qu'une porte. La plateforme en ouvre trois, qui racontent la même histoire, et
réunit ce qu'elles voient dans un seul tableau de bord.

| Leurre | Protocole | Moteur | Accès à Internet |
|---|---|---|---|
| `web01`, site web | HTTP | [Beelzebub](https://github.com/beelzebub-labs/beelzebub) 3.10.3, non modifié | aucun |
| `files01`, serveur de fichiers | SSH et Telnet | [Cowrie](https://github.com/cowrie/cowrie) 3.1.13, non modifié | aucun |
| `web01`, administration | SSH | ce projet | aucune |

Cowrie et Beelzebub tournent comme des programmes séparés, depuis leurs images officielles. Ce projet écrit
leur configuration, lit leurs journaux, et n'y change rien.

## L'entreprise fictive

*Quervalis Fret*, petit transitaire, n'existe pas. Son domaine se termine par `.example`, réservé à cet usage,
et ses adresses sont privées. Machines, comptes, fichiers et historiques de commandes concordent d'un leurre à
l'autre.

Trois comptes pièges y sont placés :

| Compte | Trouvé sur | Fonctionne sur |
|---|---|---|
| sauvegarde | site web, fichier `/.env` | `files01` |
| déploiement | `files01`, script de sauvegarde | `web01`, SSH |
| supervision du portail | `files01`, notes d'un collègue | nulle part : son usage est noté |

Leurs mots de passe dérivent de `HONEY_WORLD_SEED`, un secret propre à votre installation. Ils n'existent nulle
part ailleurs : en utiliser un prouve donc qu'on l'a lu là, voir [suivre un visiteur](attackers.md).

Un fichier `LISEZMOI.txt` porte aussi une consigne inoffensive destinée aux agents IA. Réglez
`HONEY_WORLD_AGENT_MARKER=0` pour la retirer, puis réécrivez les fichiers des moteurs et redémarrez : des recherches sur d'autres leurres montrent que ces textes les
rendent [plus faciles à reconnaître](https://arxiv.org/abs/2605.29963).

## Tout démarrer

Avec Docker, depuis le dossier du projet, après `cp .env.example .env` :

```bash
docker build -t ssh-ai-honeypot:3 .
docker run --rm ssh-ai-honeypot:3 world seed              # copiez la ligne dans .env
docker run --rm -it ssh-ai-honeypot:3 hash-password       # copiez la ligne dans .env
```

Ajoutez à `.env` trois secrets de votre choix, de 24 caractères ou plus : `HONEY_FILES_SECRET`,
`HONEY_WEB_SECRET` et `HONEY_SSH_SECRET`. Écrivez ensuite les fichiers des moteurs, puis démarrez :

```bash
pip install . && ssh-ai-honeypot world render deploy/generated
docker compose -f deploy/docker-compose.yml --env-file .env up -d
```

Tout est publié sur localhost : web sur 8080, Telnet sur 2323, SSH sur 2221 (`files01`) et 2222 (`web01`),
tableau de bord sur 8787. Réglez `HONEY_PUBLISH=0.0.0.0` pour exposer les leurres, après avoir lu les
[notes de sécurité et de droit](security-legal.md). Le tableau de bord reste sur localhost.

`deploy/generated` contient les mots de passe pièges. Git l'ignore.

## Réglages transmis à la plateforme

Seuls les réglages de ce tableau passent de `.env` aux conteneurs, chacun vers les services qui en ont besoin : le leurre
exposé ne doit pas connaître les secrets de la console. Les autres y gardent leur valeur par défaut. Pour en changer un,
ajoutez-le au service dans `deploy/docker-compose.yml`.

| Réglage | Services | Pour |
|---|---|---|
| `HONEY_WORLD_SEED` | `web01-ssh`, `director`, `collector`, `dashboard` | même entreprise partout |
| `HONEY_RETENTION_DAYS`, `HONEY_STORE_PASSWORDS`, `HONEY_ANONYMIZE_IP` | `web01-ssh`, `director`, `collector`, `dashboard`, `alerts` | mêmes règles pour les données personnelles |
| `HONEY_WORLD_AGENT_MARKER` | `web01-ssh`, `director` | `files01` le reçoit par `world render` |
| `HONEY_AI_MODELS`, `HONEY_EXPERIMENT`, `HONEY_BUDGET_GLOBAL_USD_PER_DAY`, `HONEY_BUDGET_GLOBAL_USD_PER_MONTH`, `HONEY_BUDGET_IP_USD_PER_DAY` | `web01-ssh`, `models` | les modèles qui répondent, et leurs plafonds |
| `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `GROQ_API_KEY`, `CEREBRAS_API_KEY` | `models` | clés de ces modèles, à démarrer avec `--profile models` |
| `HONEY_MODELS_CALLS_PER_HOUR` | `models` | demandes par heure, tous visiteurs réunis |
| `HONEY_MODELS_SECRET` | `web01-ssh`, `models` | mot de passe entre les deux |
| `HONEY_CAPTURE_FILES` | `web01-ssh`, `dashboard` | [fichiers envoyés par les visiteurs](captures.md) ; le tableau de bord dit quand ils sont refusés |
| `HONEY_CAPTURE_MAX_FILE_MB`, `HONEY_CAPTURE_MAX_TOTAL_MB` | `web01-ssh` | leurs limites ; les autres gardent leur valeur par défaut |
| `HONEY_ALERTS_DISCORD_WEBHOOK`, `HONEY_ALERTS_TELEGRAM_TOKEN`, `HONEY_ALERTS_TELEGRAM_CHAT`, `HONEY_ALERTS_ON`, `HONEY_ALERTS_LONG_MINUTES`, `HONEY_ALERTS_PER_HOUR`, `HONEY_ALERTS_LANG` | `alerts` | [messages](captures.md#alertes) sur tous les leurres, lancés avec `--profile alerts` |
| `HONEY_AI_PRICES` | `web01-ssh`, `models`, `director`, `director-relay` | prix absents du catalogue |
| `HONEY_DASH_USER`, `HONEY_DASH_PASSWORD_HASH`, `HONEY_DASH_LANG` | `dashboard` | accès au tableau de bord |
| `HONEY_DIRECTOR` | `web01-ssh`, `director`, `director-relay` | [le directeur](director.md) |
| `HONEY_DIRECTOR_MODEL`, `HONEY_DIRECTOR_SECRET`, `HONEY_DIRECTOR_USD_PER_RUN`, `HONEY_DIRECTOR_USD_PER_DAY` | `director`, `director-relay` | son modèle et ses plafonds |
| `HONEY_DIRECTOR_SHELL`, `HONEY_DIRECTOR_USD_PER_SESSION` | `director` | ses droits et son plafond par session |
| `HONEY_DIRECTOR_BOX_TOKEN` | `director`, `director-box` | la porte de la boîte |
| `HONEY_DIRECTOR_API_KEY` | `director-relay` | sa propre clé |

Les ports et l'adresse de l'hôte sont `HONEY_PUBLISH`, `HONEY_HTTP_PORT`, `HONEY_TELNET_PORT`,
`HONEY_FILES_SSH_PORT`, `HONEY_PORT` et `HONEY_DASH_PORT`.

## Données personnelles sur chaque leurre

La console reçoit une copie. Chaque leurre garde la sienne, et **effacer sur la console n'efface rien ailleurs**.

| Où | Ce qui est gardé | Réglages des mots de passe et adresses | Conservation |
|---|---|---|---|
| console (`collector`, `dashboard`) | tout ce qui est reçu | suivis | automatique |
| `web01-ssh` | sessions, mots de passe, relecture, préparations du directeur, fichiers reçus, scellés dans le volume `quarantine` | suivis | automatique |
| `files01` (Cowrie) | journaux, enregistrements de terminal, fichiers envoyés par les visiteurs | **non suivis** : mots de passe en clair, adresses entières | **aucune** : voir plus bas |
| `web01-http` (Beelzebub) | journal des requêtes | **non suivis** | **aucune** : voir plus bas |
| sortie des conteneurs (`docker compose logs`) | adresses, et mots de passe pour Cowrie | **non suivis** | 30 Mo par service, disparaît avec le conteneur |

Avec `HONEY_STORE_PASSWORDS=none` ou `HONEY_ANONYMIZE_IP=1`, `web01-ssh` n'envoie ni mot de passe ni adresse entière ; il
dit toujours quel compte piège a servi. Pour Cowrie et Beelzebub, la console applique le réglage à l'arrivée, mais leurs
propres journaux restent tels quels : nettoyez-les.

### Effacer une adresse partout

Les leurres d'abord, la console en dernier. Dans ces commandes, `dc` remplace
`docker compose -f deploy/docker-compose.yml --env-file .env`, suivi de `-f deploy/director.yml` si vous utilisez le directeur.

```bash
dc exec web01-ssh ssh-ai-honeypot forget 203.0.113.9
dc stop cowrie beelzebub forward-files01 forward-web01-http
dc run --rm clean --ip 203.0.113.9
dc up -d --force-recreate front cowrie beelzebub forward-files01 forward-web01-http
dc exec collector ssh-ai-honeypot forget 203.0.113.9
```

La ligne `clean` retire des journaux des deux moteurs les lignes de cette adresse et de ses sessions, ainsi que les
enregistrements de terminal. Un enregistrement partagé avec un autre visiteur reste : Cowrie les nomme d'après leur contenu. `--force-recreate` supprime la sortie des conteneurs. Les fichiers que le visiteur a envoyés à Cowrie
sont gardés sous le nom de leur empreinte, sans adresse : supprimez-les du volume `cowrie` s'il le faut. Ceux envoyés à
`web01-ssh` partent avec `forget`.

Sur une autre machine, faites de même là-bas : `ssh-ai-honeypot forget` à côté de notre moteur, et
`ssh-ai-honeypot clean-logs <dossier> --ip <adresse>` à côté de Cowrie ou Beelzebub, arrêté.

### Appliquer la conservation aux autres moteurs

Rien n'efface de lui-même les journaux de Cowrie et de Beelzebub. Lancez ceci régulièrement, une fois par semaine par exemple,
avec la durée choisie pour `HONEY_RETENTION_DAYS` :

```bash
dc stop cowrie beelzebub
dc run --rm clean --days 30
dc up -d
```

## Des réseaux séparés

```mermaid
flowchart LR
  V[Visiteur] --> H[HAProxy]
  V --> S[web01 SSH]
  subgraph closed[Réseau sans sortie]
    C[Cowrie]
    B[Beelzebub]
  end
  H --> C
  H --> B
  S -. réseau fermé .-> M[models, facultatif] -.-> P[Fournisseur de modèle]
  C -. journal .-> F1[Transmetteur]
  B -. journal .-> F2[Transmetteur]
  S -. base .-> F3[Transmetteur]
  subgraph console[Réseau fermé]
    F1 --> K[Collecteur]
    F2 --> K
    F3 --> K
  end
  K --> D[(Base)]
  D --> W[Tableau de bord, localhost]
  D --> A[Alertes, en option] -.-> T[Discord, Telegram]
```

Cowrie télécharge les fichiers que demandent les attaquants quand il le peut. Ici, il ne le peut pas : son
réseau n'a pas de sortie. L'hôte n'a pas d'adresse sur les réseaux fermés, ce qui demande Docker 28 ou plus récent.
`web01-ssh` n'ouvre aucune connexion non plus, une fois `deploy/firewall.sh` posé : posez-le d'abord, et à chaque démarrage,
comme l'explique [production](production.md).

## Un leurre sur une autre machine

Sur la console, `ssh-ai-honeypot sensor add paris-1` affiche un nom et un secret. Sur la machine distante,
mettez-les dans `.env` avec le moteur, le fichier de journal et l'adresse de la console, puis lancez
`ssh-ai-honeypot forward`. Sur la console, lancez `ssh-ai-honeypot collect`.

- Chaque envoi est signé avec le secret du capteur (HMAC-SHA256), une heure et un nombre aléatoire : il ne peut
  être ni falsifié ni rejoué. Un capteur volé ne peut qu'ajouter des événements sous son propre nom.
- Signer n'est pas chiffrer. Entre deux machines, placez le collecteur derrière HTTPS, un VPN ou un tunnel
  SSH ; le transmetteur refuse le HTTP simple sauf si vous le permettez.
- Après une coupure, l'envoi reprend où il s'était arrêté. Un événement reçu deux fois est gardé une fois.
- `ssh-ai-honeypot sensor list` montre le dernier message de chacun ; `sensor disable <nom>` en coupe un.

## Format d'événement

Chaque moteur est traduit dans un format unique, décrit par un schéma JSON,
[`events.schema.json`](../../ssh_ai_honeypot/events.schema.json), version 1 :

```json
{"v": 1, "id": "9f2c…", "ts": 1766689200.5, "sensor": "files01", "engine": "cowrie",
 "protocol": "telnet", "session": "72c03cd0af6d", "src": {"ip": "203.0.113.40", "port": 38984},
 "type": "command", "data": {"line": "uname -a", "answer": "local"}}
```

La console refuse ce qui n'y correspond pas, ce qui est daté hors de la période de conservation, ou ce qui
porte le nom d'un autre capteur. Pour ajouter un moteur, écrivez un lecteur dans `ssh_ai_honeypot/sensors/` :
les deux existants font moins de 70 lignes chacun.

## Limites

- Les enregistrements de terminal de Cowrie restent sur le capteur : pas de relecture dans le tableau de bord
  pour `files01`.
- Beelzebub note les requêtes une à une. Elles sont regroupées en visites par adresse, avec un écart de 15
  minutes ; deux personnes derrière une même adresse sont confondues.
- `files01` répond sans modèle : un programme que Cowrie ne connaît pas reçoit `command not found`.
