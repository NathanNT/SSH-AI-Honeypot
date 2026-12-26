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
| vos données | la base du leurre, qu'il peut lire, falsifier ou effacer, et les fichiers envoyés par d'autres intrus, scellés |
| vos autres machines | rien, si le serveur ne contient rien d'autre |

## Le serveur

1. Louez un petit serveur pour ce seul usage : Linux, 2 processeurs, 2 Go de mémoire, Docker 28 ou plus récent. Aucun autre service,
   aucune clé, aucun mot de passe réutilisé. Vérifiez que l'hébergeur accepte les leurres.
2. Dans le pare-feu de l'hébergeur, hors du serveur, autorisez en entrée : le port 22 pour tous, votre port
   d'administration pour votre adresse. En sortie : 80, 443, DNS et NTP, dont les mises à jour ont besoin.
   Ce que le leurre lui-même peut faire est décidé par `deploy/firewall.sh`, pas ici.
3. Déplacez votre serveur SSH sur un autre port, par clé seulement, et vérifiez que vous entrez avant de continuer.
4. Activez les mises à jour de sécurité automatiques.

## Installer

```bash
git clone https://github.com/NathanNT/SSH-AI-Honeypot.git && cd SSH-AI-Honeypot
sudo cp deploy/firewall.sh /usr/local/sbin/honeypot-firewall
sudo cp deploy/honeypot-firewall.service /etc/systemd/system/
sudo systemctl enable --now honeypot-firewall
cp .env.example .env && chmod 600 .env
sudo docker build -t ssh-ai-honeypot:3 .
sudo docker run --rm -it ssh-ai-honeypot:3 hash-password   # copiez la ligne affichée dans .env
```

Le pare-feu vient après Docker, qui apporte `iptables`, et avant les conteneurs. Il vérifie ce qu'il a posé et dit `on,
checked`, ou échoue. Ensuite, Docker ne démarre plus sans lui. Docker ouvre lui-même les ports publiés, quoi qu'en dise `ufw`.

Dans `.env`, choisissez au moins :

| Réglage | Pourquoi |
|---|---|
| `HONEY_HOSTNAME`, `HONEY_DOMAIN`, `HONEY_FAKE_PRIVATE_IP` | l'identité par défaut d'un projet public le trahit |
| `HONEY_STORE_PASSWORDS=hash` | beaucoup des mots de passe essayés appartiennent à des victimes |
| `HONEY_RETENTION_DAYS` | ne gardez pas plus longtemps que nécessaire |
| `HONEY_CAPTURE_FILES=0` | si vous n'êtes pas prêt à détenir ce que des inconnus envoient |
| `HONEY_CPUS` | processeurs que le leurre peut utiliser, 1 par défaut |
| `HONEY_CHECK_TARGET` | deux témoins qui répondent, que `check-prod` ne doit pas réussir à joindre : une adresse publique et **l'adresse publique de ce serveur avec votre port d'administration**, comme `1.1.1.1:443,203.0.113.7:2200`. Sans le second, un port d'administration resté ouvert au leurre ne se voit pas |
| `HONEY_PUBLISH` | laissez-le vide tant que tout n'est pas vert ci-dessous |

## Contrôler, puis ouvrir

```bash
sudo docker compose up -d
sudo docker compose exec honeypot ssh-ai-honeypot check-prod
sudo sh deploy/firewall.sh status && echo "en vigueur"
```

1. Chaque ligne de `check-prod` dit `ok`. Sinon, elle dit quoi faire. Vérifiez que les témoins de `HONEY_CHECK_TARGET`
   répondent bien depuis le serveur lui-même : un témoin éteint ne prouve rien. `status` finit par `en vigueur`. Il faut les
   deux : `check-prod` ne voit que ce qu'il a essayé, `status` voit les règles.
2. Restez-en là quelques jours. Le leurre ne répond que sur le serveur : joignez-le, comme le tableau de bord, par le tunnel
   ci-dessous, en ajoutant `-L 2222:127.0.0.1:2222`. Redémarrez le serveur une fois, et relancez les deux contrôles.
3. Mettez ensuite `HONEY_PUBLISH=0.0.0.0` et `HONEY_PORT=22` dans `.env`, puis lancez `sudo docker compose up -d`.

Le tableau de bord n'est jamais public : `ssh -p <port d'administration> -L 8787:127.0.0.1:8787 vous@serveur`.

## Avec un modèle

Commencez sans. Créez ensuite une clé pour ce seul usage, **avec un plafond de dépense chez le fournisseur**, et mettez
`HONEY_AI_MODELS`, la clé et un `HONEY_MODELS_SECRET` au hasard dans `.env` :

```bash
echo COMPOSE_PROFILES=models >> .env      # models,alerts pour les deux
sudo docker compose up -d
```

La clé va à `models`, jamais au leurre. Le texte du visiteur part chez le fournisseur : voir les
[données personnelles](security-legal.md#données-personnelles-rgpd).

## Chaque jour, chaque semaine

- **Les alertes** disent ce qui mérite un regard : voir [alertes](captures.md#alertes).
- **Mettez à jour** chaque semaine : `git pull`, `sudo cp deploy/firewall.sh /usr/local/sbin/honeypot-firewall`,
  `sudo systemctl reload honeypot-firewall`, `sudo docker compose build --pull`, `sudo docker compose up -d`, puis
  de nouveau `check-prod` et `status`.
- **Regardez ce que le pare-feu a arrêté.** `sudo sh deploy/firewall.sh status` le compte. Sur `hp-front`, `DROP` doit rester
  proche de zéro : le leurre n'a aucune raison d'ouvrir une connexion. S'il monte, arrêtez tout et regardez.
- **Si `status` dit que nos règles ne passent pas en premier**, un autre outil, comme fail2ban, a mis les siennes devant :
  `sudo systemctl reload honeypot-firewall` remet les nôtres en tête.

## Si quelque chose cloche

```bash
sudo docker compose stop honeypot        # plus personne n'entre
sudo docker compose logs honeypot > honeypot.log
```

Cette installation laisse de côté [la VM](vm-isolation.md) et [le directeur](director.md) : les deux demandent un passage à
travers les réseaux fermés, et aucun n'a été essayé pour de vrai.

Ne nettoyez pas une machine dont quelqu'un a pris le contrôle : copiez ce qu'il vous faut, effacez-la, et installez-en une neuve. Remplacez la clé du modèle et
le mot de passe du tableau de bord.
