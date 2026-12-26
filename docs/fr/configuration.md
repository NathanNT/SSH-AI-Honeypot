# Configuration

Les réglages viennent des variables d'environnement ou d'un fichier `.env` dans le dossier de travail ;
l'environnement l'emporte. [`.env.example`](../../.env.example) les liste tous. Une valeur invalide arrête
le programme avec un message ; lancez `ssh-ai-honeypot check-config` pour vérifier.

## Serveur SSH

| Variable | Défaut | Effet |
|---|---|---|
| `HONEY_HOST` | `127.0.0.1` | Adresse d'écoute |
| `HONEY_PORT` | `2222` | Port d'écoute |
| `HONEY_HOSTKEY_DIR` | `data/hostkeys` | Dossier des clés d'hôte, créées au premier démarrage. Gardez-le : un serveur dont la clé change est suspect |
| `HONEY_SSH_VERSION` | `SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u7` | Version annoncée aux clients |
| `HONEY_DEBUG` | `0` | 1 affiche les erreurs de session |
| `HONEY_ALLOW_ROOT` | `0` | 1 laisse le serveur tourner en root ; sinon, il refuse |
| `HONEY_CHECK_TARGET` | – | `check-prod` essaie de se connecter à ces `adresse:port`, des adresses IP séparées par des virgules, et échoue si l'une répond. Donnez un témoin à vous, qui répond depuis ailleurs |

## La machine montrée aux visiteurs

| Variable | Défaut | Effet |
|---|---|---|
| `HONEY_HOSTNAME` | `web01` | Nom de la machine |
| `HONEY_DOMAIN` | `internal` | Nom de domaine |
| `HONEY_FAKE_PRIVATE_IP` | `10.20.0.14` | Adresse montrée par `ip a` |
| `HONEY_FAKE_PUBLIC_IP` | – | Adresse montrée par `curl ifconfig.me`. Mettez la vraie adresse publique : le visiteur sait laquelle il a appelée. Vide : la commande expire |
| `HONEY_WELCOME` | – | Texte affiché à la connexion à la place de celui de Debian (`\n` pour un saut de ligne) |
| `HONEY_PROMPT` | – | Invite fixe à la place de `user@host:dir$` |

## Accès et limites

| Variable | Défaut | Effet |
|---|---|---|
| `HONEY_ACCESS_AFTER_ATTEMPTS` | `3` | Numéro de l'essai de mot de passe accepté, par adresse |
| `HONEY_ATTEMPT_RESET_WINDOW_SEC` | `600` | Secondes sans essai avant de repartir de zéro |
| `HONEY_RATE_MAX_COMMANDS` | `100` | Commandes permises par adresse dans la fenêtre ci-dessous |
| `HONEY_RATE_WINDOW_SEC` | `60` | Durée de cette fenêtre, en secondes |
| `HONEY_BAN_DURATION_SEC` | `300` | Secondes pendant lesquelles une adresse au-dessus de la limite est refusée |
| `HONEY_MAX_CONNECTIONS` | `100` | Connexions simultanées, toutes adresses |
| `HONEY_MAX_CONNECTIONS_PER_IP` | `8` | Connexions simultanées par adresse (par /64 en IPv6) |
| `HONEY_SHELL_WORKERS` | `20` | Processus qui exécutent les commandes des visiteurs, toutes adresses |
| `HONEY_SHELL_WORKERS_PER_IP` | `4` | Commandes d'une même adresse exécutées en même temps ; les suivantes attendent |
| `HONEY_SHELL_WORKER_MB` | `128` | Mémoire d'un de ces processus, en Mo ; le système refuse au-delà |
| `HONEY_SHELL_TOTAL_MB` | `512` | Mémoire de l'ensemble, en Mo ; au-delà, le plus gros est arrêté |
| `HONEY_IDLE_TIMEOUT_SEC` | `300` | Secondes sans saisie avant la déconnexion |
| `HONEY_SESSION_TIMEOUT_SEC` | `3600` | Durée maximale d'une session, en secondes |
| `HONEY_MAX_SLEEP_SEC` | `30` | Attente réelle maximale pour `sleep` et ses semblables |
| `HONEY_STATE_TTL_SEC` | `3600` | Secondes pendant lesquelles une adresse retrouve ses fichiers |

## Stockage et vie privée

| Variable | Défaut | Effet |
|---|---|---|
| `HONEY_DB_PATH` | `data/honeypot.db` | Base SQLite |
| `HONEY_RETENTION_DAYS` | `30` | Jours avant l'effacement d'une session |
| `HONEY_DB_MAX_MB` | `2048` | Taille maximale de la base, en Mo. Au-delà, les sessions les plus anciennes sont effacées |
| `HONEY_STORE_PASSWORDS` | `clear` | `clear` (en clair), `hash` (empreinte salée) ou `none` (rien) |
| `HONEY_ANONYMIZE_IP` | `0` | 1 ne garde que le réseau de l'adresse (/24, ou /48 en IPv6) |
| `HONEY_GEOIP_DB` | – | Base de localisation (`.mmdb`), lue sur place |

## Fichiers envoyés par les visiteurs

| Variable | Défaut | Effet |
|---|---|---|
| `HONEY_CAPTURE_FILES` | `1` | 1 accepte les fichiers envoyés par `scp` et `sftp`, voir [fichiers reçus](captures.md). 0 les refuse tous |
| `HONEY_QUARANTINE_DIR` | `data/quarantine` | Dossier des fichiers scellés, hors des dossiers synchronisés |
| `HONEY_CAPTURE_MAX_FILE_MB` | `10` | Plus gros fichier, en Mo |
| `HONEY_CAPTURE_MAX_SESSION_MB` | `50` | Données acceptées pour une session, en Mo |
| `HONEY_CAPTURE_MAX_SESSION_FILES` | `50` | Fichiers acceptés pour une session |
| `HONEY_CAPTURE_MAX_IP_MB_PER_DAY` | `100` | Données acceptées pour une adresse sur un jour, en Mo |
| `HONEY_CAPTURE_MAX_IP_FILES_PER_DAY` | `200` | Fichiers acceptés pour une adresse sur un jour |
| `HONEY_CAPTURE_MAX_TOTAL_MB` | `1024` | Taille de toute la quarantaine, en Mo. Au-delà, les nouveaux fichiers sont refusés |
| `HONEY_CAPTURE_MAX_TOTAL_FILES` | `5000` | Nombre de fichiers dans la quarantaine |
| `HONEY_CAPTURE_MAX_SECONDS` | `300` | Durée maximale de l'envoi d'un fichier, en secondes |

## Alertes

| Variable | Défaut | Effet |
|---|---|---|
| `HONEY_ALERTS_DISCORD_WEBHOOK` | – | Adresse d'un webhook Discord. Un secret. Lue par `alerts run` seulement, voir [alertes](captures.md#alertes) |
| `HONEY_ALERTS_TELEGRAM_TOKEN` | – | Jeton d'un bot Telegram. Un secret |
| `HONEY_ALERTS_TELEGRAM_CHAT` | – | Conversation où écrit le bot : un numéro, ou `@canal` |
| `HONEY_ALERTS_ON` | `file,person,lure,long` | Ce qui mérite un message : `file` (fichier), `person` (vraie personne), `lure` (compte piège), `long` (visite longue), `model` (a parlé au modèle) |
| `HONEY_ALERTS_LONG_MINUTES` | `10` | Minutes au bout desquelles une visite est longue |
| `HONEY_ALERTS_PER_HOUR` | `6` | Messages par heure au plus ; le reste est regroupé |
| `HONEY_ALERTS_LANG` | `fr` | `fr` ou `en` |

## Réponses de l'IA

| Variable | Défaut | Effet |
|---|---|---|
| `HONEY_AI_MODELS` | – | Modèles essayés dans l'ordre, voir plus bas. Vide : aucun modèle |
| `HONEY_AI_FIRST_TOKEN_TIMEOUT_SEC` | `2.5` | Attente maximale du premier mot |
| `HONEY_AI_TOTAL_TIMEOUT_SEC` | `8` | Durée maximale d'une réponse complète, tous modèles compris |
| `HONEY_AI_MAX_OUTPUT_TOKENS` | `700` | Jetons de sortie par réponse (600 de plus pour un modèle qui raisonne) |
| `HONEY_AI_CACHE_TTL_SEC` | `86400` | Durée de vie d'une réponse en cache |
| `HONEY_AI_MAX_CONCURRENCY` | `8` | Appels simultanés au modèle |
| `HONEY_AI_PRICES` | – | Prix des modèles absents du catalogue |
| `HONEY_EXPERIMENT` | – | Groupes de modèles à comparer sur de vrais visiteurs, voir [attaquants et comparaisons](attackers.md) |
| `HONEY_SYSTEM_PROMPT` | – | Consignes ajoutées à celles du programme |

## Plafonds de dépense, en dollars US

| Variable | Défaut | Effet |
|---|---|---|
| `HONEY_BUDGET_GLOBAL_USD_PER_DAY` | `1` | Toutes adresses, par jour (UTC) |
| `HONEY_BUDGET_GLOBAL_USD_PER_MONTH` | `10` | Toutes adresses, par mois |
| `HONEY_BUDGET_IP_USD_PER_DAY` | `0.05` | Par adresse et par jour |
| `HONEY_AI_CALLS_PER_IP_PER_HOUR` | `60` | Appels par adresse et par heure, même gratuits |

## Le courtier des modèles

| Variable | Défaut | Effet |
|---|---|---|
| `HONEY_MODELS_URL` | – | Où le leurre trouve le courtier (`ssh-ai-honeypot models`). Avec lui, `serve` refuse de démarrer s'il connaît une clé de fournisseur. Vide : le leurre appelle lui-même les fournisseurs, pour un essai local. Hors de votre réseau, HTTPS seulement |
| `HONEY_MODELS_SECRET` | – | Partagé par le leurre et le courtier, pour signer les demandes : 24 caractères au moins. Il ne donne aucun accès aux fournisseurs |
| `HONEY_MODELS_HOST` | `127.0.0.1` | Adresse d'écoute du courtier |
| `HONEY_MODELS_PORT` | `8792` | Port d'écoute du courtier |
| `HONEY_MODELS_ALLOW_REMOTE` | `0` | 1 autorise une autre adresse que localhost, dans un réseau privé |
| `HONEY_MODELS_CALLS_PER_HOUR` | `600` | Appels par heure que le courtier accepte, tous visiteurs confondus |

## Passage vers une VM

| Variable | Défaut | Effet |
|---|---|---|
| `HONEY_SANDBOX_ENABLED` | `0` | 1 active la fonction. Lisez d'abord [l'isolation de la VM](vm-isolation.md) |
| `HONEY_SANDBOX_BACKEND` | – | `proxmox`, `libvirt` ou `fake` (n'exécute rien, pour les essais) |
| `HONEY_SANDBOX_TIMEOUT_SEC` | `5` | Durée maximale d'une exécution |
| `HONEY_SANDBOX_MAX_OUTPUT_BYTES` | `32768` | Taille maximale de la sortie |
| `HONEY_SANDBOX_MAX_PER_SESSION` | `20` | Exécutions par session |
| `HONEY_SANDBOX_MAX_PER_IP_PER_HOUR` | `40` | Exécutions par adresse et par heure |
| `HONEY_SANDBOX_MAX_PER_HOUR` | `200` | Exécutions par heure, toutes adresses |
| `HONEY_SANDBOX_SNAPSHOT` | `clean` | Nom de l'instantané propre |
| `HONEY_PROXMOX_URL` | – | Adresse de l'API, en https uniquement |
| `HONEY_PROXMOX_NODE` | – | Nom du nœud |
| `HONEY_PROXMOX_VMID` | `0` | Numéro de la VM |
| `HONEY_PROXMOX_TOKEN_ID` | – | Nom du jeton (`user@realm!nom`) |
| `HONEY_PROXMOX_TOKEN_SECRET` | – | Secret du jeton |
| `HONEY_PROXMOX_CA_FILE` | – | Autorité de certification de l'hôte, si elle est privée |
| `HONEY_LIBVIRT_URI` | `qemu:///system` | Connexion libvirt |
| `HONEY_LIBVIRT_DOMAIN` | – | Nom de la VM |

## Entreprise fictive

| Variable | Défaut | Effet |
|---|---|---|
| `HONEY_WORLD_SEED` | – | Secret dont dérivent tous les mots de passe pièges (`world seed`). Vide : simple serveur Debian |
| `HONEY_WORLD_HOST` | `web01` | Machine jouée par ce serveur SSH : `web01` ou `files01` |
| `HONEY_WORLD_AGENT_MARKER` | `1` | 1 ajoute une consigne inoffensive que les agents IA ont tendance à suivre |

## Le directeur

| Variable | Défaut | Effet |
|---|---|---|
| `HONEY_DIRECTOR` | – | `fake` (factice, sans modèle), `claude` ou `codex`. Vide : désactivé. Exige `HONEY_WORLD_SEED` |
| `HONEY_DIRECTOR_MODEL` | – | Modèle d'un vrai directeur : `anthropic:modèle@effort` ou `openai:modèle@effort`. Son prix doit être connu |
| `HONEY_DIRECTOR_SHELL` | `0` | 1 donne à l'agent un terminal dans sa boîte. Rarement utile : les outils suffisent |
| `HONEY_DIRECTOR_HOST` | `127.0.0.1` | Adresse d'écoute des outils |
| `HONEY_DIRECTOR_PORT` | `8790` | Son port |
| `HONEY_DIRECTOR_ALLOW_REMOTE` | `0` | 1 autorise les outils et le relais à écouter ailleurs que sur localhost : seulement pour le réseau fermé des conteneurs |
| `HONEY_DIRECTOR_URL` | `http://127.0.0.1:8790` | Adresse des outils, vue de la boîte |
| `HONEY_RELAY_HOST` | `127.0.0.1` | Adresse d'écoute du relais |
| `HONEY_RELAY_PORT` | `8791` | Son port |
| `HONEY_RELAY_URL` | `http://127.0.0.1:8791` | Adresse du relais, vue de la boîte |
| `HONEY_DIRECTOR_SECRET` | – | Signe les laissez-passer de chaque préparation. Partagé par le directeur et le relais, jamais donné à la boîte. 24 caractères ou plus |
| `HONEY_DIRECTOR_BOX_TOKEN` | – | Permet à la boîte de demander un travail. 24 caractères ou plus, différent du secret |
| `HONEY_DIRECTOR_THRESHOLD` | `4` | Points nécessaires pour réveiller le directeur |
| `HONEY_DIRECTOR_MAX_SECONDS` | `240` | Durée maximale d'une préparation, en secondes |
| `HONEY_DIRECTOR_MAX_ACTIONS` | `40` | Nombre maximal d'appels d'outils par préparation |
| `HONEY_DIRECTOR_RUNS_PER_SESSION` | `2` | Nombre maximal de préparations par session |
| `HONEY_DIRECTOR_RUNS_PER_IP_PER_DAY` | `4` | Nombre maximal de préparations par adresse, sur 24 heures |
| `HONEY_DIRECTOR_RUNS_PER_DAY` | `20` | Nombre maximal de préparations au total, sur 24 heures |
| `HONEY_DIRECTOR_USD_PER_RUN` | `0.5` | Plafond de dépense d'une préparation, tenu par le relais |
| `HONEY_DIRECTOR_USD_PER_SESSION` | `0.8` | Plafond de dépense d'une session |
| `HONEY_DIRECTOR_USD_PER_DAY` | `2` | Plafond de dépense d'une journée, séparé de celui de l'acteur |

## Plusieurs capteurs

| Variable | Défaut | Effet |
|---|---|---|
| `HONEY_COLLECTOR_HOST` | `127.0.0.1` | Adresse du collecteur d'événements |
| `HONEY_COLLECTOR_PORT` | `8789` | Son port |
| `HONEY_COLLECTOR_ALLOW_REMOTE` | `0` | 1 permet une adresse autre que localhost |
| `HONEY_ENROLL` | – | Capteurs déclarés au démarrage, `nom:secret,nom:secret` |
| `HONEY_SENSOR_NAME` | – | Sur un capteur : son nom |
| `HONEY_SENSOR_SECRET` | – | Sur un capteur : son secret |
| `HONEY_SENSOR_ENGINE` | – | `cowrie`, `beelzebub` ou `native` |
| `HONEY_SENSOR_SOURCE` | – | Fichier de journal, ou base d'un capteur natif |
| `HONEY_SENSOR_STATE` | `data/forward.json` | Où est gardée la position de lecture |
| `HONEY_CONSOLE_URL` | `http://127.0.0.1:8789` | Adresse du collecteur, en https sauf en local |
| `HONEY_CONSOLE_ALLOW_HTTP` | `0` | 1 permet http sur un lien privé |

## Tableau de bord

| Variable | Défaut | Effet |
|---|---|---|
| `HONEY_DASH_HOST` | `127.0.0.1` | Adresse d'écoute |
| `HONEY_DASH_PORT` | `8787` | Port d'écoute |
| `HONEY_DASH_USER` | `admin` | Nom d'utilisateur |
| `HONEY_DASH_PASSWORD_HASH` | – | Empreinte du mot de passe créée par `hash-password`. Vide : un mot de passe aléatoire à chaque démarrage |
| `HONEY_DASH_ALLOW_REMOTE` | `0` | 1 permet une adresse autre que localhost ; une empreinte est alors obligatoire |
| `HONEY_DASH_ALLOWED_HOSTS` | – | Autres noms d'hôte acceptés, séparés par des virgules |
| `HONEY_DASH_SECURE_COOKIE` | `0` | 1 derrière HTTPS |
| `HONEY_DASH_LANG` | `fr` | `fr` ou `en` |

## Clés et fournisseurs

Chaque fournisseur a une clé et, au besoin, une autre adresse. Ne remplissez que ce que vous utilisez.

| Nom dans `HONEY_AI_MODELS` | Clé | Adresse |
|---|---|---|
| `openai` | `OPENAI_API_KEY` | `OPENAI_BASE_URL` |
| `anthropic` | `ANTHROPIC_API_KEY` | `ANTHROPIC_BASE_URL` |
| `google` | `GEMINI_API_KEY` | `GEMINI_BASE_URL` |
| `groq` | `GROQ_API_KEY` | `GROQ_BASE_URL` |
| `cerebras` | `CEREBRAS_API_KEY` | `CEREBRAS_BASE_URL` |
| `fireworks` | `FIREWORKS_API_KEY` | `FIREWORKS_BASE_URL` |
| `together` | `TOGETHER_API_KEY` | `TOGETHER_BASE_URL` |
| `local` (Ollama, vLLM, llama.cpp) | aucune | `LOCAL_BASE_URL`, `http://127.0.0.1:11434/v1` par défaut |
| `compat` (tout serveur compatible OpenAI) | `COMPAT_API_KEY` | `COMPAT_BASE_URL` |

Une clé n'est jamais envoyée en HTTP simple, sauf vers localhost.

## Choisir les modèles

```bash
HONEY_AI_MODELS=anthropic:claude-haiku-5-5,openai:gpt-6-luna,cerebras:gpt-oss-120b
```

Les modèles sont essayés de gauche à droite. Le suivant prend le relais si le précédent échoue, refuse ou
reste muet. Un modèle sans clé est ignoré. Ajoutez `@effort` pour fixer l'effort de raisonnement, par
exemple `openai:gpt-6.2-sol@low` ; sinon le catalogue prend la valeur la plus rapide acceptée.

Les plafonds ont besoin d'un prix. Un modèle absent de
[`models.json`](../../ssh_ai_honeypot/ai/models.json) est refusé tant que vous n'en donnez pas un, en
dollars par million de jetons (entrée/cache/sortie) :

```bash
HONEY_AI_PRICES=groq:un-modele=0.10/0.05/0.40
```
