# SSH AI Honeypot

*[English version](README.md)*

Un faux serveur SSH. Il ressemble à un petit serveur web Debian, laisse entrer les attaquants après
quelques mots de passe, répond à leurs commandes et enregistre tout pour que vous puissiez l'étudier.

> **Expérimental : ne l'exposez pas encore à Internet.** Il n'a tourné qu'en local, avec des visiteurs simulés. La partie
> qui isole les commandes des visiteurs dans des processus séparés a des tests automatiques, mais aucune relecture
> indépendante. Aucun vrai modèle, agent ni machine virtuelle n'a été essayé. Voir les
> [limites connues](docs/fr/decisions.md#limites-connues).

- **Rapide et crédible.** Une vraie grammaire de shell et quelque 180 commandes locales répondent à la
  plupart des lignes en quelques millisecondes. Un modèle de langage ne traite que le reste, au fil de
  l'eau, avec un délai strict.
- **Le modèle de votre choix.** OpenAI, Anthropic, Google, hébergeurs rapides (Groq, Cerebras...) ou
  serveur local. Plafonds de dépense fermes par adresse, par jour et par mois.
- **Rien ne s'exécute vraiment.** Les commandes agissent sur une machine en mémoire. Les téléchargements
  sont notés, jamais effectués. Les fichiers envoyés par `scp` ou `sftp` sont gardés scellés, pour que vous puissiez
  les étudier : rien ne les ouvre ni ne les lance. Un passage vers une VM jetable existe en option, désactivé par défaut,
  derrière une politique fixe.
- **Tableau de bord privé.** Sessions en direct, relecture du terminal, identifiants, carte, coûts, et un
  rapport par session : intention, techniques MITRE ATT&CK, indicateurs de compromission.
- **Alertes.** En option : quelques messages sur Discord ou Telegram, quand un fichier arrive ou qu'une visite mérite un regard.
- **Plusieurs leurres, une seule histoire.** Des leurres SSH, Telnet et web partagent une entreprise fictive. Les
  comptes pièges trouvés sur l'un fonctionnent sur un autre : on peut suivre le parcours d'un visiteur. Telnet et
  web s'appuient sur [Cowrie](https://github.com/cowrie/cowrie) et
  [Beelzebub](https://github.com/beelzebub-labs/beelzebub).
- **Un directeur en coulisses.** Facultatif : un agent lit ce que fait le visiteur et prépare la pièce suivante,
  comme la base de données que cite un fichier de réglages. Les brouillons sont contrôlés avant d'être vus. Essayé
  avec un remplaçant factice seulement : aucun vrai agent n'a encore tourné.
- **Qui et quoi.** Une estimation « script, personne ou agent IA », avec ses preuves. Des campagnes, exportées en
  STIX 2.1 et Sigma.

![La veille du tableau de bord, avec des données de démonstration](docs/images/overview-desktop.jpg)

## L'essayer en cinq minutes, sans rien exposer

Python 3.11 ou plus récent.

```bash
python -m venv .venv
. .venv/bin/activate            # Windows : .venv\Scripts\Activate.ps1
pip install ".[intel]"           # intel : export STIX des campagnes
cp .env.example .env             # HONEY_DASH_LANG=en pour un tableau de bord en anglais
ssh-ai-honeypot dashboard --demo   # visiteurs inventés, http://127.0.0.1:8787, mot de passe affiché au démarrage
```

Dans un second terminal, lancez le leurre et attaquez-le vous-même :

```bash
ssh-ai-honeypot serve
ssh -p 2222 root@127.0.0.1      # n'importe quel mot de passe, accepté au troisième essai
```

Tout écoute sur localhost par défaut. Lisez les [notes de sécurité et de droit](docs/fr/security-legal.md)
avant de rendre le leurre accessible depuis Internet.

## Documentation

| Français | English |
|---|---|
| [Présentation](docs/fr/overview.md) | [Overview](docs/en/overview.md) |
| [Installation](docs/fr/install.md) | [Installation](docs/en/install.md) |
| [Labo](docs/fr/lab.md) | [Lab](docs/en/lab.md) |
| [Production](docs/fr/production.md) | [Production](docs/en/production.md) |
| [Configuration](docs/fr/configuration.md) | [Configuration](docs/en/configuration.md) |
| [Architecture](docs/fr/architecture.md) | [Architecture](docs/en/architecture.md) |
| [Étude des modèles](docs/fr/model-study.md) | [Model study](docs/en/model-study.md) |
| [Isolation de la VM](docs/fr/vm-isolation.md) | [VM isolation](docs/en/vm-isolation.md) |
| [Plusieurs leurres, une console](docs/fr/platform.md) | [Several decoys, one console](docs/en/platform.md) |
| [Le directeur](docs/fr/director.md) | [The director](docs/en/director.md) |
| [Attaquants et comparaisons](docs/fr/attackers.md) | [Attackers and experiments](docs/en/attackers.md) |
| [Fichiers reçus et alertes](docs/fr/captures.md) | [Files received and alerts](docs/en/captures.md) |
| [Tableau de bord](docs/fr/dashboard.md) | [Dashboard](docs/en/dashboard.md) |
| [Sécurité et droit](docs/fr/security-legal.md) | [Security and legal notes](docs/en/security-legal.md) |
| [Réutilisation et crédits](docs/fr/reuse.md) | [Reuse and credits](docs/en/reuse.md) |
| [Choix et limites](docs/fr/decisions.md) | [Design choices and limits](docs/en/decisions.md) |

## Développement

```bash
pip install -e ".[dev]"
pytest                          # avec un vrai client SSH, sur 127.0.0.1 uniquement
python tools/run_tests.py       # les mêmes tests, en parallèle
ruff check . && ruff format --check .
python -m bench.run --simulate  # fait tourner le banc d'essai sans aucun appel
python -m bench.injections      # jusqu'où vont les injections, sans aucun appel
```
