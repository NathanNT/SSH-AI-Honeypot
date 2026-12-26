# Fichiers reçus et alertes

## Les fichiers envoyés par les visiteurs

Le leurre accepte les fichiers envoyés par `scp`, ancien ou nouveau, et `sftp`. Le visiteur les retrouve dans la machine
inventée : `ls`, `cat` et `sha256sum` concordent. En lancer un est une fiction : rien ne se passe, et rien ne s'affiche.

| Quoi | Où cela se passe |
|---|---|
| Lire le protocole SFTP ou scp | dans le processus enfermé du visiteur, comme n'importe quelle commande |
| Parcourir les dossiers, renommer, supprimer, télécharger | sur les fichiers inventés, en mémoire ; aucun vrai chemin n'est jamais ouvert |
| Écrire le contenu | dans le serveur, qui déplace des octets sans regarder leur sens |
| Décrire le fichier : nom, chemin, taille, SHA-256, issue | dans la base, le tableau de bord, les rapports et la console |

Le serveur écrit lui-même le contenu parce que le processus enfermé ne peut pas ouvrir de fichier, et ne le doit pas.
C'est la seule chose nouvelle qu'il fait : aucun analyseur n'y a été ajouté.

### La quarantaine

- **Rien n'ouvre le contenu.** Ni ce programme, ni la VM, ni un modèle, ni l'agent du directeur, ni un service en ligne.
  Il ne quitte jamais la machine : une console ne reçoit que la description.
- **Codé dès le premier octet.** Un fichier sur le disque commence par une phrase qui dit ce que c'est, puis une clé
  aléatoire, puis le contenu codé avec elle (AES-256, mode compteur). Le but n'est pas le secret : aucun système ne peut
  le lancer par erreur, et un antivirus n'y trouve rien à supprimer.
- **Notre nom, pas le leur.** `<SHA-256>.quarantine`, calculé par le serveur. Un même contenu envoyé deux fois n'est gardé
  qu'une fois.
- **Peu de droits.** Le dossier est réservé au compte du serveur, les fichiers sont en lecture seule sous Linux et jamais
  exécutables. Le dossier dit à git de l'ignorer.
- **Tout ou rien.** Un envoi qui s'arrête ne laisse rien sur le disque. Un plantage laisse un fichier `.part` illisible,
  effacé au démarrage suivant ou en quelques minutes.
- **La même fin que la session.** Effacer une session, une adresse, ou dépasser `HONEY_RETENTION_DAYS` efface ses
  fichiers, sauf si une autre session a apporté le même contenu. Le serveur le fait en moins d'une minute ; `purge` et
  `forget` le font tout de suite.

### Limites

Chacune est un [réglage](configuration.md) : taille d'un fichier, d'une session, d'une adresse sur un jour, nombre de
fichiers, durée d'un envoi, et taille de toute la quarantaine. Au-delà, le visiteur voit un disque plein et le refus est
noté. Une quarantaine pleine refuse les nouveaux fichiers et garde les anciens : sinon, un intrus pourrait chasser ce que
d'autres ont laissé.

`HONEY_CAPTURE_FILES=0` coupe tout : `scp` et `sftp` sont refusés, comme avant. C'est activé par défaut. Les fichiers sont
ce que les intrus apportent de plus utile à étudier, un serveur qui refuse `sftp` paraît étrange, et les limites, le codage
et l'écoute en local par défaut bornent le risque. Coupez-le si vous n'êtes pas prêt à détenir ce que des inconnus envoient :
voir les [notes de sécurité et de droit](security-legal.md#les-fichiers-envoyés-par-des-intrus).

### Le modèle et les fichiers

Un modèle reçoit les commandes récentes du visiteur et leur sortie. Si le visiteur affiche un fichier qu'il a envoyé, avec
`cat` par exemple, sa session pourrait ensuite le citer. À partir de ce moment, plus rien n'est demandé à un modèle, à la VM
ou à l'agent du directeur pour ce visiteur : seule l'émulation locale répond, jusqu'à l'oubli de ses fichiers
(`HONEY_STATE_TTL_SEC`). Les empreintes, les tailles et les noms ne comptent pas comme du contenu. La sortie montrée au
visiteur reste enregistrée, et transmise à la console, comme n'importe quel écran.

### Étudier un fichier

```bash
ssh-ai-honeypot files list
ssh-ai-honeypot files extract <SHA-256> --to echantillon.bin
```

`extract` écrit le vrai contenu, après un avertissement et une question. Faites-le seulement sur une machine isolée. Le
tableau de bord ne propose jamais le contenu. Pour savoir si un fichier est déjà connu, cherchez son empreinte : envoyer le
fichier lui-même à un service en ligne peut prévenir son auteur, et partager les données de quelqu'un.

## Alertes

Un processus séparé lit la base et écrit sur Discord, Telegram ou les deux. Le serveur exposé ne l'attend pas et n'a pas
besoin de ses secrets.

```bash
ssh-ai-honeypot alerts test   # un message d'essai, maintenant
ssh-ai-honeypot alerts run    # à laisser tourner
```

| `HONEY_ALERTS_ON` | Un message quand... |
|---|---|
| `file` | un visiteur a envoyé un fichier, ou s'en est vu refuser un |
| `person` | le visiteur est probablement une vraie personne, voir [attaquants](attackers.md) |
| `lure` | un compte piège a été utilisé |
| `long` | une visite dure, ou compte 40 commandes ou plus |

Rien n'est envoyé pour un essai de mot de passe. Chaque raison est dite une fois par visite. Ce qui se passe en 20 secondes
va dans un seul message, avec cinq visites au plus et « et N autres visites » pour le reste. `HONEY_ALERTS_PER_HOUR` plafonne
les messages, même après un redémarrage ; ce qui attend va dans le suivant.

**Discord.** Paramètres du serveur, Intégrations, Webhooks : créez-en un et mettez son adresse dans
`HONEY_ALERTS_DISCORD_WEBHOOK`.

**Telegram.** Créez un bot avec BotFather, mettez son jeton dans `HONEY_ALERTS_TELEGRAM_TOKEN` et le numéro de votre
conversation dans `HONEY_ALERTS_TELEGRAM_CHAT`. Écrivez une fois au bot, sinon il ne peut pas répondre.

Ces deux valeurs sont des secrets : qui les a peut écrire en votre nom. Elles ne sont jamais affichées, enregistrées ni
montrées. Les hôtes sont fixes (`discord.com`, `api.telegram.org`), en HTTPS, sans suivre de redirection.

Ce qu'a écrit un visiteur est hostile dans un message aussi. Peu de choses en sont citées : des noms de fichiers et des
empreintes, nettoyés, coupés, placés dans un extrait de code, pour qu'ils n'appellent personne, ne mettent rien en forme et
n'ouvrent rien. Un message ne contient aucun mot de passe. Il contient l'adresse du visiteur, tronquée si
`HONEY_ANONYMIZE_IP=1` : Discord et Telegram reçoivent alors des données personnelles.

Si un service est lent, saturé ou absent, le processus attend comme on le lui demande, essaie cinq fois, puis abandonne le
message. Les visites n'en souffrent pas.

## Non vérifié

- Cette partie a des tests automatiques, mais aucune relecture indépendante pour l'instant.
- Aucun message n'a été envoyé aux vrais Discord ou Telegram : les tests utilisent un serveur local qui joue leur rôle.
- Aucun vrai programme malveillant n'a été reçu : tous les fichiers des tests sont inoffensifs, et fabriqués par eux.
- Les conteneurs n'ont pas été lancés avec le nouveau volume et le service `alerts`.
- `scp` et `sftp` ont été essayés avec OpenSSH 10.5 sous Windows, l'OpenSSH d'Ubuntu 24.04 et paramiko. Aucun autre client.
