"""Write docs/en and docs/fr/configuration.md from one table, so that they cannot diverge.

python tools/build_config_docs.py
"""

from ssh_ai_honeypot.config import Settings

D = {
    f.metadata["env"]: f.default
    for f in Settings.__dataclass_fields__.values()
    if "env" in f.metadata
}
G = [
    (
        "SSH server",
        "Serveur SSH",
        [
            ("HONEY_HOST", "Listening address", "Adresse d'écoute"),
            ("HONEY_PORT", "Listening port", "Port d'écoute"),
            (
                "HONEY_HOSTKEY_DIR",
                "Folder of the host keys, created at first start. Keep it: a server whose key changes is suspicious",
                "Dossier des clés d'hôte, créées au premier démarrage. Gardez-le : un serveur dont la clé change est suspect",
            ),
            ("HONEY_SSH_VERSION", "Version string sent to clients", "Version annoncée aux clients"),
            ("HONEY_DEBUG", "1 prints session errors", "1 affiche les erreurs de session"),
            (
                "HONEY_ALLOW_ROOT",
                "1 lets the server run as root; without it, it refuses",
                "1 laisse le serveur tourner en root ; sinon, il refuse",
            ),
            (
                "HONEY_CHECK_TARGET",
                "`check-prod` tries to connect to these `address:port`, IP addresses separated by commas, and fails if one answers. Give a witness of your own that answers from elsewhere",
                "`check-prod` essaie de se connecter à ces `adresse:port`, des adresses IP séparées par des virgules, et échoue si l'une répond. Donnez un témoin à vous, qui répond depuis ailleurs",
            ),
        ],
    ),
    (
        "The machine visitors see",
        "La machine montrée aux visiteurs",
        [
            ("HONEY_HOSTNAME", "Host name", "Nom de la machine"),
            ("HONEY_DOMAIN", "Domain name", "Nom de domaine"),
            ("HONEY_FAKE_PRIVATE_IP", "Address shown by `ip a`", "Adresse montrée par `ip a`"),
            (
                "HONEY_FAKE_PUBLIC_IP",
                "Address shown by `curl ifconfig.me`. Set it to the real public address: the visitor knows which one was dialled. Empty: the command times out",
                "Adresse montrée par `curl ifconfig.me`. Mettez la vraie adresse publique : le visiteur sait laquelle il a appelée. Vide : la commande expire",
            ),
            (
                "HONEY_WELCOME",
                "Text shown at login instead of the Debian one (`\\n` for a new line)",
                "Texte affiché à la connexion à la place de celui de Debian (`\\n` pour un saut de ligne)",
            ),
            (
                "HONEY_PROMPT",
                "Fixed prompt instead of `user@host:dir$`",
                "Invite fixe à la place de `user@host:dir$`",
            ),
        ],
    ),
    (
        "Access and limits",
        "Accès et limites",
        [
            (
                "HONEY_ACCESS_AFTER_ATTEMPTS",
                "Number of the password attempt that is accepted, per address",
                "Numéro de l'essai de mot de passe accepté, par adresse",
            ),
            (
                "HONEY_ATTEMPT_RESET_WINDOW_SEC",
                "Seconds without an attempt before the count restarts",
                "Secondes sans essai avant de repartir de zéro",
            ),
            (
                "HONEY_RATE_MAX_COMMANDS",
                "Commands allowed per address in the window below",
                "Commandes permises par adresse dans la fenêtre ci-dessous",
            ),
            (
                "HONEY_RATE_WINDOW_SEC",
                "Length of that window, in seconds",
                "Durée de cette fenêtre, en secondes",
            ),
            (
                "HONEY_BAN_DURATION_SEC",
                "Seconds during which an address over the limit is refused",
                "Secondes pendant lesquelles une adresse au-dessus de la limite est refusée",
            ),
            (
                "HONEY_MAX_CONNECTIONS",
                "Simultaneous connections, all addresses",
                "Connexions simultanées, toutes adresses",
            ),
            (
                "HONEY_MAX_CONNECTIONS_PER_IP",
                "Simultaneous connections per address (per /64 in IPv6)",
                "Connexions simultanées par adresse (par /64 en IPv6)",
            ),
            (
                "HONEY_SHELL_WORKERS",
                "Processes that run visitors' commands, all addresses",
                "Processus qui exécutent les commandes des visiteurs, toutes adresses",
            ),
            (
                "HONEY_SHELL_WORKERS_PER_IP",
                "Commands of one address that run at the same time; the next ones wait",
                "Commandes d'une même adresse exécutées en même temps ; les suivantes attendent",
            ),
            (
                "HONEY_SHELL_WORKER_MB",
                "Memory of one of these processes, in MB; the system refuses more",
                "Mémoire d'un de ces processus, en Mo ; le système refuse au-delà",
            ),
            (
                "HONEY_SHELL_TOTAL_MB",
                "Memory of all of them, in MB; past it, the largest one is ended",
                "Mémoire de l'ensemble, en Mo ; au-delà, le plus gros est arrêté",
            ),
            (
                "HONEY_IDLE_TIMEOUT_SEC",
                "Seconds without input before logout",
                "Secondes sans saisie avant la déconnexion",
            ),
            (
                "HONEY_SESSION_TIMEOUT_SEC",
                "Longest session, in seconds",
                "Durée maximale d'une session, en secondes",
            ),
            (
                "HONEY_MAX_SLEEP_SEC",
                "Longest real wait for `sleep` and the like",
                "Attente réelle maximale pour `sleep` et ses semblables",
            ),
            (
                "HONEY_STATE_TTL_SEC",
                "Seconds during which an address finds its files again",
                "Secondes pendant lesquelles une adresse retrouve ses fichiers",
            ),
        ],
    ),
    (
        "Storage and privacy",
        "Stockage et vie privée",
        [
            ("HONEY_DB_PATH", "SQLite database", "Base SQLite"),
            (
                "HONEY_RETENTION_DAYS",
                "Days before a session is erased",
                "Jours avant l'effacement d'une session",
            ),
            (
                "HONEY_DB_MAX_MB",
                "Largest database, in MB. Beyond it, the oldest sessions are erased",
                "Taille maximale de la base, en Mo. Au-delà, les sessions les plus anciennes sont effacées",
            ),
            (
                "HONEY_STORE_PASSWORDS",
                "`clear`, `hash` (salted fingerprint) or `none`",
                "`clear` (en clair), `hash` (empreinte salée) ou `none` (rien)",
            ),
            (
                "HONEY_ANONYMIZE_IP",
                "1 stores only the network of the address (/24, or /48 in IPv6)",
                "1 ne garde que le réseau de l'adresse (/24, ou /48 en IPv6)",
            ),
            (
                "HONEY_GEOIP_DB",
                "Location database (`.mmdb`), read locally",
                "Base de localisation (`.mmdb`), lue sur place",
            ),
        ],
    ),
    (
        "Files sent by visitors",
        "Fichiers envoyés par les visiteurs",
        [
            (
                "HONEY_CAPTURE_FILES",
                "1 accepts files sent with `scp` and `sftp`, see [files received](captures.md). 0 refuses them all",
                "1 accepte les fichiers envoyés par `scp` et `sftp`, voir [fichiers reçus](captures.md). 0 les refuse tous",
            ),
            (
                "HONEY_QUARANTINE_DIR",
                "Folder of the sealed files, away from synchronised folders",
                "Dossier des fichiers scellés, hors des dossiers synchronisés",
            ),
            ("HONEY_CAPTURE_MAX_FILE_MB", "Largest file, in MB", "Plus gros fichier, en Mo"),
            (
                "HONEY_CAPTURE_MAX_SESSION_MB",
                "Most data for one session, in MB",
                "Données acceptées pour une session, en Mo",
            ),
            (
                "HONEY_CAPTURE_MAX_SESSION_FILES",
                "Most files for one session",
                "Fichiers acceptés pour une session",
            ),
            (
                "HONEY_CAPTURE_MAX_IP_MB_PER_DAY",
                "Most data for one address in a day, in MB",
                "Données acceptées pour une adresse sur un jour, en Mo",
            ),
            (
                "HONEY_CAPTURE_MAX_IP_FILES_PER_DAY",
                "Most files for one address in a day",
                "Fichiers acceptés pour une adresse sur un jour",
            ),
            (
                "HONEY_CAPTURE_MAX_TOTAL_MB",
                "Size of the whole quarantine, in MB. Beyond it, new files are refused",
                "Taille de toute la quarantaine, en Mo. Au-delà, les nouveaux fichiers sont refusés",
            ),
            (
                "HONEY_CAPTURE_MAX_TOTAL_FILES",
                "Number of files in the quarantine",
                "Nombre de fichiers dans la quarantaine",
            ),
            (
                "HONEY_CAPTURE_MAX_SECONDS",
                "Longest transfer of one file, in seconds",
                "Durée maximale de l'envoi d'un fichier, en secondes",
            ),
        ],
    ),
    (
        "Alerts",
        "Alertes",
        [
            (
                "HONEY_ALERTS_DISCORD_WEBHOOK",
                "Address of a Discord webhook. A secret. Read by `alerts run` only, see [alerts](captures.md#alerts)",
                "Adresse d'un webhook Discord. Un secret. Lue par `alerts run` seulement, voir [alertes](captures.md#alertes)",
            ),
            (
                "HONEY_ALERTS_TELEGRAM_TOKEN",
                "Token of a Telegram bot. A secret",
                "Jeton d'un bot Telegram. Un secret",
            ),
            (
                "HONEY_ALERTS_TELEGRAM_CHAT",
                "Conversation where the bot writes: a number, or `@channel`",
                "Conversation où écrit le bot : un numéro, ou `@canal`",
            ),
            (
                "HONEY_ALERTS_ON",
                "What deserves a message: `file`, `person`, `lure`, `long`, `model`",
                "Ce qui mérite un message : `file` (fichier), `person` (vraie personne), `lure` (compte piège), `long` (visite longue), `model` (a parlé au modèle)",
            ),
            (
                "HONEY_ALERTS_LONG_MINUTES",
                "Minutes after which a visit is long",
                "Minutes au bout desquelles une visite est longue",
            ),
            (
                "HONEY_ALERTS_PER_HOUR",
                "Most messages in an hour; the rest is grouped",
                "Messages par heure au plus ; le reste est regroupé",
            ),
            ("HONEY_ALERTS_LANG", "`fr` or `en`", "`fr` ou `en`"),
        ],
    ),
    (
        "AI answers",
        "Réponses de l'IA",
        [
            (
                "HONEY_AI_MODELS",
                "Models tried in order, see below. Empty: no model",
                "Modèles essayés dans l'ordre, voir plus bas. Vide : aucun modèle",
            ),
            (
                "HONEY_AI_FIRST_TOKEN_TIMEOUT_SEC",
                "Longest wait for the first word",
                "Attente maximale du premier mot",
            ),
            (
                "HONEY_AI_TOTAL_TIMEOUT_SEC",
                "Longest complete answer, all models included",
                "Durée maximale d'une réponse complète, tous modèles compris",
            ),
            (
                "HONEY_AI_MAX_OUTPUT_TOKENS",
                "Output tokens per answer (600 more for a model that reasons)",
                "Jetons de sortie par réponse (600 de plus pour un modèle qui raisonne)",
            ),
            (
                "HONEY_AI_CACHE_TTL_SEC",
                "Lifetime of a cached answer",
                "Durée de vie d'une réponse en cache",
            ),
            ("HONEY_AI_MAX_CONCURRENCY", "Simultaneous model calls", "Appels simultanés au modèle"),
            (
                "HONEY_AI_PRICES",
                "Prices of models missing from the catalogue",
                "Prix des modèles absents du catalogue",
            ),
            (
                "HONEY_EXPERIMENT",
                "Groups of models to compare on real visitors, see [attackers and experiments](attackers.md)",
                "Groupes de modèles à comparer sur de vrais visiteurs, voir [attaquants et comparaisons](attackers.md)",
            ),
            (
                "HONEY_SYSTEM_PROMPT",
                "Instructions added to the built-in ones",
                "Consignes ajoutées à celles du programme",
            ),
        ],
    ),
    (
        "Spending caps, in US dollars",
        "Plafonds de dépense, en dollars US",
        [
            (
                "HONEY_BUDGET_GLOBAL_USD_PER_DAY",
                "All addresses, per day (UTC)",
                "Toutes adresses, par jour (UTC)",
            ),
            (
                "HONEY_BUDGET_GLOBAL_USD_PER_MONTH",
                "All addresses, per month",
                "Toutes adresses, par mois",
            ),
            ("HONEY_BUDGET_IP_USD_PER_DAY", "Per address, per day", "Par adresse et par jour"),
            (
                "HONEY_AI_CALLS_PER_IP_PER_HOUR",
                "Calls per address and per hour, even free ones",
                "Appels par adresse et par heure, même gratuits",
            ),
        ],
    ),
    (
        "The model broker",
        "Le courtier des modèles",
        [
            (
                "HONEY_MODELS_URL",
                "Where the honeypot finds the broker (`ssh-ai-honeypot models`). With it, `serve` refuses to start if it knows a provider key. Empty: the honeypot calls the providers itself, for a local trial. Outside your own network, HTTPS only",
                "Où le leurre trouve le courtier (`ssh-ai-honeypot models`). Avec lui, `serve` refuse de démarrer s'il connaît une clé de fournisseur. Vide : le leurre appelle lui-même les fournisseurs, pour un essai local. Hors de votre réseau, HTTPS seulement",
            ),
            (
                "HONEY_MODELS_SECRET",
                "Shared by the honeypot and the broker, to sign requests: 24 characters or more. It gives no access to the providers",
                "Partagé par le leurre et le courtier, pour signer les demandes : 24 caractères au moins. Il ne donne aucun accès aux fournisseurs",
            ),
            (
                "HONEY_MODELS_HOST",
                "Listening address of the broker",
                "Adresse d'écoute du courtier",
            ),
            ("HONEY_MODELS_PORT", "Listening port of the broker", "Port d'écoute du courtier"),
            (
                "HONEY_MODELS_ALLOW_REMOTE",
                "1 allows an address other than localhost, inside a private network",
                "1 autorise une autre adresse que localhost, dans un réseau privé",
            ),
            (
                "HONEY_MODELS_CALLS_PER_HOUR",
                "Calls per hour that the broker accepts, for all visitors",
                "Appels par heure que le courtier accepte, tous visiteurs confondus",
            ),
        ],
    ),
    (
        "Pass-through to a VM",
        "Passage vers une VM",
        [
            (
                "HONEY_SANDBOX_ENABLED",
                "1 turns the feature on. Read [VM isolation](vm-isolation.md) first",
                "1 active la fonction. Lisez d'abord [l'isolation de la VM](vm-isolation.md)",
            ),
            (
                "HONEY_SANDBOX_BACKEND",
                "`proxmox`, `libvirt` or `fake` (runs nothing, for tests)",
                "`proxmox`, `libvirt` ou `fake` (n'exécute rien, pour les essais)",
            ),
            ("HONEY_SANDBOX_TIMEOUT_SEC", "Longest execution", "Durée maximale d'une exécution"),
            ("HONEY_SANDBOX_MAX_OUTPUT_BYTES", "Longest output", "Taille maximale de la sortie"),
            ("HONEY_SANDBOX_MAX_PER_SESSION", "Executions per session", "Exécutions par session"),
            (
                "HONEY_SANDBOX_MAX_PER_IP_PER_HOUR",
                "Executions per address and per hour",
                "Exécutions par adresse et par heure",
            ),
            (
                "HONEY_SANDBOX_MAX_PER_HOUR",
                "Executions per hour, all addresses",
                "Exécutions par heure, toutes adresses",
            ),
            ("HONEY_SANDBOX_SNAPSHOT", "Name of the clean snapshot", "Nom de l'instantané propre"),
            (
                "HONEY_PROXMOX_URL",
                "Address of the API, https only",
                "Adresse de l'API, en https uniquement",
            ),
            ("HONEY_PROXMOX_NODE", "Node name", "Nom du nœud"),
            ("HONEY_PROXMOX_VMID", "VM number", "Numéro de la VM"),
            (
                "HONEY_PROXMOX_TOKEN_ID",
                "Token name (`user@realm!name`)",
                "Nom du jeton (`user@realm!nom`)",
            ),
            ("HONEY_PROXMOX_TOKEN_SECRET", "Token secret", "Secret du jeton"),
            (
                "HONEY_PROXMOX_CA_FILE",
                "Certificate authority of the host, if it is private",
                "Autorité de certification de l'hôte, si elle est privée",
            ),
            ("HONEY_LIBVIRT_URI", "libvirt connection", "Connexion libvirt"),
            ("HONEY_LIBVIRT_DOMAIN", "VM name", "Nom de la VM"),
        ],
    ),
    (
        "Fictional company",
        "Entreprise fictive",
        [
            (
                "HONEY_WORLD_SEED",
                "Secret from which every decoy password is derived (`world seed`). Empty: plain Debian server",
                "Secret dont dérivent tous les mots de passe pièges (`world seed`). Vide : simple serveur Debian",
            ),
            (
                "HONEY_WORLD_HOST",
                "Which host this SSH server plays: `web01` or `files01`",
                "Machine jouée par ce serveur SSH : `web01` ou `files01`",
            ),
            (
                "HONEY_WORLD_AGENT_MARKER",
                "1 adds a harmless instruction that AI agents tend to follow",
                "1 ajoute une consigne inoffensive que les agents IA ont tendance à suivre",
            ),
        ],
    ),
    (
        "The director",
        "Le directeur",
        [
            (
                "HONEY_DIRECTOR",
                "`fake` (scripted, no model), `claude` or `codex`. Empty: off. Needs `HONEY_WORLD_SEED`",
                "`fake` (factice, sans modèle), `claude` ou `codex`. Vide : désactivé. Exige `HONEY_WORLD_SEED`",
            ),
            (
                "HONEY_DIRECTOR_MODEL",
                "Model of a real director: `anthropic:model@effort` or `openai:model@effort`. Its price must be known",
                "Modèle d'un vrai directeur : `anthropic:modèle@effort` ou `openai:modèle@effort`. Son prix doit être connu",
            ),
            (
                "HONEY_DIRECTOR_SHELL",
                "1 gives the agent a shell inside its box. Rarely useful: the tools are enough",
                "1 donne à l'agent un terminal dans sa boîte. Rarement utile : les outils suffisent",
            ),
            (
                "HONEY_DIRECTOR_HOST",
                "Listening address of the tools",
                "Adresse d'écoute des outils",
            ),
            ("HONEY_DIRECTOR_PORT", "Its port", "Son port"),
            (
                "HONEY_DIRECTOR_ALLOW_REMOTE",
                "1 allows the tools and the relay to listen elsewhere than on localhost: for the closed network of the containers only",
                "1 autorise les outils et le relais à écouter ailleurs que sur localhost : seulement pour le réseau fermé des conteneurs",
            ),
            (
                "HONEY_DIRECTOR_URL",
                "Address of the tools, as the box sees it",
                "Adresse des outils, vue de la boîte",
            ),
            ("HONEY_RELAY_HOST", "Listening address of the relay", "Adresse d'écoute du relais"),
            ("HONEY_RELAY_PORT", "Its port", "Son port"),
            (
                "HONEY_RELAY_URL",
                "Address of the relay, as the box sees it",
                "Adresse du relais, vue de la boîte",
            ),
            (
                "HONEY_DIRECTOR_SECRET",
                "Signs the passes of each run. Shared by the director and the relay, never given to the box. 24 characters or more",
                "Signe les laissez-passer de chaque préparation. Partagé par le directeur et le relais, jamais donné à la boîte. 24 caractères ou plus",
            ),
            (
                "HONEY_DIRECTOR_BOX_TOKEN",
                "Lets the box ask for a job. 24 characters or more, different from the secret",
                "Permet à la boîte de demander un travail. 24 caractères ou plus, différent du secret",
            ),
            (
                "HONEY_DIRECTOR_THRESHOLD",
                "Points a session needs to wake the director",
                "Points nécessaires pour réveiller le directeur",
            ),
            (
                "HONEY_DIRECTOR_MAX_SECONDS",
                "Longest run, in seconds",
                "Durée maximale d'une préparation, en secondes",
            ),
            (
                "HONEY_DIRECTOR_MAX_ACTIONS",
                "Most tool calls in one run",
                "Nombre maximal d'appels d'outils par préparation",
            ),
            (
                "HONEY_DIRECTOR_RUNS_PER_SESSION",
                "Most runs for one session",
                "Nombre maximal de préparations par session",
            ),
            (
                "HONEY_DIRECTOR_RUNS_PER_IP_PER_DAY",
                "Most runs for one address, over 24 hours",
                "Nombre maximal de préparations par adresse, sur 24 heures",
            ),
            (
                "HONEY_DIRECTOR_RUNS_PER_DAY",
                "Most runs in total, over 24 hours",
                "Nombre maximal de préparations au total, sur 24 heures",
            ),
            (
                "HONEY_DIRECTOR_USD_PER_RUN",
                "Spending cap of one run, held by the relay",
                "Plafond de dépense d'une préparation, tenu par le relais",
            ),
            (
                "HONEY_DIRECTOR_USD_PER_SESSION",
                "Spending cap of one session",
                "Plafond de dépense d'une session",
            ),
            (
                "HONEY_DIRECTOR_USD_PER_DAY",
                "Spending cap of a day, separate from the actor's",
                "Plafond de dépense d'une journée, séparé de celui de l'acteur",
            ),
        ],
    ),
    (
        "Several sensors",
        "Plusieurs capteurs",
        [
            (
                "HONEY_COLLECTOR_HOST",
                "Address of the event collector",
                "Adresse du collecteur d'événements",
            ),
            ("HONEY_COLLECTOR_PORT", "Its port", "Son port"),
            (
                "HONEY_COLLECTOR_ALLOW_REMOTE",
                "1 allows an address other than localhost",
                "1 permet une adresse autre que localhost",
            ),
            (
                "HONEY_ENROLL",
                "Sensors declared at start, `name:secret,name:secret`",
                "Capteurs déclarés au démarrage, `nom:secret,nom:secret`",
            ),
            ("HONEY_SENSOR_NAME", "On a sensor: its name", "Sur un capteur : son nom"),
            ("HONEY_SENSOR_SECRET", "On a sensor: its secret", "Sur un capteur : son secret"),
            (
                "HONEY_SENSOR_ENGINE",
                "`cowrie`, `beelzebub` or `native`",
                "`cowrie`, `beelzebub` ou `native`",
            ),
            (
                "HONEY_SENSOR_SOURCE",
                "Log file, or database of a native sensor",
                "Fichier de journal, ou base d'un capteur natif",
            ),
            (
                "HONEY_SENSOR_STATE",
                "Where the reading position is kept",
                "Où est gardée la position de lecture",
            ),
            (
                "HONEY_CONSOLE_URL",
                "Address of the collector, https unless it is local",
                "Adresse du collecteur, en https sauf en local",
            ),
            (
                "HONEY_CONSOLE_ALLOW_HTTP",
                "1 allows http on a private link",
                "1 permet http sur un lien privé",
            ),
        ],
    ),
    (
        "Dashboard",
        "Tableau de bord",
        [
            ("HONEY_DASH_HOST", "Listening address", "Adresse d'écoute"),
            ("HONEY_DASH_PORT", "Listening port", "Port d'écoute"),
            ("HONEY_DASH_USER", "User name", "Nom d'utilisateur"),
            (
                "HONEY_DASH_PASSWORD_HASH",
                "Password hash made by `hash-password`. Empty: a random password at each start",
                "Empreinte du mot de passe créée par `hash-password`. Vide : un mot de passe aléatoire à chaque démarrage",
            ),
            (
                "HONEY_DASH_ALLOW_REMOTE",
                "1 allows an address other than localhost; a password hash is then required",
                "1 permet une adresse autre que localhost ; une empreinte est alors obligatoire",
            ),
            (
                "HONEY_DASH_ALLOWED_HOSTS",
                "Other host names accepted, comma separated",
                "Autres noms d'hôte acceptés, séparés par des virgules",
            ),
            ("HONEY_DASH_SECURE_COOKIE", "1 behind HTTPS", "1 derrière HTTPS"),
            ("HONEY_DASH_LANG", "`fr` or `en`", "`fr` ou `en`"),
        ],
    ),
]
assert {n for g in G for n, *_ in g[2]} == set(D), set(D) ^ {n for g in G for n, *_ in g[2]}


def show(v):
    return (
        "–"
        if v == ""
        else f"`{int(v) if isinstance(v, bool) else (f'{v:g}' if isinstance(v, float) else v)}`"
    )


HEAD = {
    "en": """# Configuration

Settings come from environment variables or from a `.env` file in the working directory; the environment
wins. [`.env.example`](../../.env.example) lists them all. An invalid value stops the program with a
message; run `ssh-ai-honeypot check-config` to check.
""",
    "fr": """# Configuration

Les réglages viennent des variables d'environnement ou d'un fichier `.env` dans le dossier de travail ;
l'environnement l'emporte. [`.env.example`](../../.env.example) les liste tous. Une valeur invalide arrête
le programme avec un message ; lancez `ssh-ai-honeypot check-config` pour vérifier.
""",
}
TAIL = {
    "en": """
## Keys and providers

Each provider has a key and, if needed, another address. Fill only what you use.

| Name in `HONEY_AI_MODELS` | Key | Address |
|---|---|---|
| `openai` | `OPENAI_API_KEY` | `OPENAI_BASE_URL` |
| `anthropic` | `ANTHROPIC_API_KEY` | `ANTHROPIC_BASE_URL` |
| `google` | `GEMINI_API_KEY` | `GEMINI_BASE_URL` |
| `groq` | `GROQ_API_KEY` | `GROQ_BASE_URL` |
| `cerebras` | `CEREBRAS_API_KEY` | `CEREBRAS_BASE_URL` |
| `fireworks` | `FIREWORKS_API_KEY` | `FIREWORKS_BASE_URL` |
| `together` | `TOGETHER_API_KEY` | `TOGETHER_BASE_URL` |
| `local` (Ollama, vLLM, llama.cpp) | none | `LOCAL_BASE_URL`, `http://127.0.0.1:11434/v1` by default |
| `compat` (any OpenAI-compatible server) | `COMPAT_API_KEY` | `COMPAT_BASE_URL` |

A key is never sent over plain HTTP, except to localhost.

## Choosing the models

```bash
HONEY_AI_MODELS=anthropic:claude-haiku-5-5,openai:gpt-6-luna,cerebras:gpt-oss-120b
```

Models are tried from left to right. The next one is used if the previous one fails, refuses or stays
silent. A model without a key is skipped. Add `@effort` to set the reasoning effort, for example
`openai:gpt-6.2-sol@low`; without it, the catalogue picks the fastest supported value.

Caps need a price. A model that is not in [`models.json`](../../ssh_ai_honeypot/ai/models.json) is refused
until you give one, in dollars per million tokens (input/cached/output):

```bash
HONEY_AI_PRICES=groq:some-model=0.10/0.05/0.40
```
""",
    "fr": """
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
""",
}
for i, lang in ((0, "en"), (1, "fr")):
    out = HEAD[lang]
    for g in G:
        out += f"\n## {g[i]}\n\n| Variable | {('Default', 'Défaut')[i]} | {('Effect', 'Effet')[i]} |\n|---|---|---|\n"
        out += "".join(f"| `{r[0]}` | {show(D[r[0]])} | {r[1 + i]} |\n" for r in g[2])
    open(f"docs/{lang}/configuration.md", "w", encoding="utf8", newline="\n").write(
        out + TAIL[lang]
    )
