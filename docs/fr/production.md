# Production

Comment mettre le leurre sur Internet en ayant le moins possible à perdre. Lisez d'abord les
[notes de sécurité et de droit](security-legal.md), et essayez le [labo](lab.md).

## L'idée

Supposez qu'un jour quelqu'un prenne le contrôle du processus exposé. La gravité dépend de ce qu'il y trouve :

| Il cherche | Ce qu'il y a |
|---|---|
| une sortie, pour attaquer ailleurs | aucune : le pare-feu coupe toute connexion qu'il ouvre, et les noms ne sont pas résolus |
| la clé du modèle | rien : elle est dans `models`, sur un réseau fermé, avec ses propres plafonds |
| votre machine | aucun privilège, un disque en lecture seule, rien de la machine à l'intérieur |
| vos données | la base du leurre, et les fichiers envoyés par d'autres intrus, scellés |
| vos autres machines | rien, si le serveur ne contient rien d'autre |

## Le serveur

1. Louez un petit serveur pour ce seul usage : Linux, 2 Go de mémoire, Docker 28 ou plus récent. Aucun autre service,
   aucune clé, aucun mot de passe réutilisé. Vérifiez que l'hébergeur accepte les leurres.
2. Dans le pare-feu de l'hébergeur, hors du serveur, autorisez en entrée : le port 22 pour tous, votre port
   d'administration pour votre adresse. En sortie : 443 et DNS le temps d'installer, puis seulement avec un modèle ou des alertes.
3. Déplacez votre serveur SSH sur un autre port, par clé seulement, et vérifiez que vous entrez avant de continuer.
4. Activez les mises à jour de sécurité automatiques.

## Installer

```bash
git clone https://github.com/NathanNT/SSH-AI-Honeypot.git && cd SSH-AI-Honeypot
sudo cp deploy/firewall.sh /usr/local/sbin/honeypot-firewall
sudo cp deploy/honeypot-firewall.service /etc/systemd/system/
sudo systemctl enable --now honeypot-firewall
cp .env.example .env && chmod 600 .env
sudo docker compose build
sudo docker run --rm -it ssh-ai-honeypot:3 hash-password   # copiez la ligne affichée dans .env
```

Le pare-feu vient en premier : Docker ne démarre pas sans lui, sur cette machine faite pour cela. Docker ouvre lui-même les
ports publiés, quoi qu'en dise `ufw`.

Dans `.env`, choisissez au moins :

| Réglage | Pourquoi |
|---|---|
| `HONEY_HOSTNAME`, `HONEY_DOMAIN`, `HONEY_FAKE_PRIVATE_IP` | l'identité par défaut d'un projet public le trahit |
| `HONEY_STORE_PASSWORDS=hash` | beaucoup des mots de passe essayés appartiennent à des victimes |
| `HONEY_RETENTION_DAYS` | ne gardez pas plus longtemps que nécessaire |
| `HONEY_CAPTURE_FILES=0` | si vous n'êtes pas prêt à détenir ce que des inconnus envoient |
| `HONEY_PUBLISH` | laissez-le vide tant que tout n'est pas vert ci-dessous |

## Contrôler, puis ouvrir

```bash
sudo docker compose up -d
sudo docker compose exec honeypot ssh-ai-honeypot check-prod
sudo sh deploy/firewall.sh status
```

1. Chaque ligne de `check-prod` dit `ok`. Sinon, elle dit quoi faire.
2. Restez-en là quelques jours, le port ouvert à votre seule adresse. Regardez le tableau de bord et les journaux.
3. Mettez ensuite `HONEY_PUBLISH=0.0.0.0` et `HONEY_PORT=22` dans `.env`, puis lancez `sudo docker compose up -d`.

Le tableau de bord n'est jamais public : `ssh -p <port d'administration> -L 8787:127.0.0.1:8787 vous@serveur`.

## Avec un modèle

Commencez sans. Créez ensuite une clé pour ce seul usage, **avec un plafond de dépense chez le fournisseur**, et mettez
`HONEY_AI_MODELS`, la clé et un `HONEY_MODELS_SECRET` au hasard dans `.env` :

```bash
sudo docker compose --profile models up -d
```

La clé va à `models`, jamais au leurre. Le texte du visiteur part chez le fournisseur : voir les
[données personnelles](security-legal.md#données-personnelles-rgpd).

## Chaque jour, chaque semaine

- **Les alertes** disent ce qui mérite un regard : voir [alertes](captures.md#alertes).
- **Mettez à jour** chaque semaine : `git pull`, `sudo docker compose build --pull`, `sudo docker compose up -d`, puis de nouveau `check-prod`.
- **Regardez ce que le pare-feu a arrêté.** `sudo sh deploy/firewall.sh status` le compte. Sur `hp-front`, `DROP` doit rester
  proche de zéro : le leurre n'a aucune raison d'ouvrir une connexion. S'il monte, arrêtez tout et regardez.

## Si quelque chose cloche

```bash
sudo docker compose stop honeypot        # plus personne n'entre
sudo docker compose logs honeypot > honeypot.log
```

Ne nettoyez pas la machine : copiez ce qu'il vous faut, effacez-la, et installez-en une neuve. Remplacez la clé du modèle et
le mot de passe du tableau de bord.
