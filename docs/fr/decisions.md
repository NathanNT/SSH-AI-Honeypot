# Choix et limites

## Choix

| Choix | Raison |
|---|---|
| Réécrire plutôt que corriger | La première version reconnaissait les commandes au début du texte brut : tubes, `;` et redirections ne pouvaient pas fonctionner. |
| Tout sur localhost par défaut | Exposer un leurre doit être une décision, pas un oubli. |
| Programme inconnu : `command not found` sans modèle | C'est ce que fait une vraie machine, c'est gratuit, et cela arrête les phrases adressées au modèle. |
| De simples requêtes HTTP plutôt que trois bibliothèques de fournisseurs | Une seule règle de délai, aucune relance cachée, moins de code sur une machine exposée. En échange, il faut suivre à la main un changement de protocole. |
| Troisième mot de passe accepté, puis retenu | Accepter le premier est un indice bien connu. Le retenir permet à un robot de revenir. |
| Modèles qui raisonnent : effort minimal | La lenteur trahit un leurre plus sûrement qu'une petite erreur. |
| Cache commun aux visiteurs | La clé comprend l'état de la machine : deux robots qui jouent le même script reçoivent la même réponse, comme sur un vrai serveur. |
| Pas de prix, pas d'appel | Un plafond impossible à calculer n'est pas un plafond. |
| La demande du modèle ne contient aucune commande | Rien à valider, rien à détourner. |
| VM sans carte réseau | Plus facile à prouver qu'un pare-feu. |
| Refuser de démarrer si l'isolation n'est pas prouvée | Personne ne lit un avertissement dans un journal. |
| Rapport par règles fixes, sans modèle | Reproductible, gratuit, et hors de portée du visiteur. |
| Les lignes des visiteurs dans des processus séparés | Les limites vérifiées dans le programme ont été contournées à chaque relecture ; le système peut arrêter un processus, pas un fil. |
| Fichiers reçus : codés sur le disque, jamais ouverts | Un échantillon ne peut pas être lancé par erreur, et un antivirus ne le retire pas. |
| Une quarantaine pleine refuse les nouveaux fichiers | Supprimer les plus anciens laisserait un intrus effacer ce que d'autres ont laissé. |
| Des alertes envoyées par un processus à part | Le serveur exposé ne détient aucun de vos secrets pour elles, et n'attend jamais. |
| Une liste d'appels système permis, pas d'appels interdits | Ce à quoi personne n'a pensé est refusé aussi. Sans le filtre, le serveur ne démarre pas. |
| Les clés des fournisseurs chez un courtier à part | Le processus qui reçoit des inconnus ne peut pas livrer ce qu'il ignore. Le courtier reçoit des faits, jamais des consignes. |
| Du code, pas un second modèle, décide de ce qui parle à un modèle | Un modèle qui juge se laisse convaincre aussi, coûte du temps et de l'argent, et ne se teste pas ligne par ligne. |
| Un modèle ne lit que ce qu'un programme connaît | Une liste de mots interdits n'est jamais complète, et un seul mot qui reste suffit pour demander quelque chose. Les lignes qui n'entrent pas dans la grammaire reçoivent une panne : quelques lignes ordinaires en font les frais. |
| Les programmes courants ont une réponse dans le code | La plupart des leurres démarrent sans modèle. `git status` ne doit pas y échouer, et ce qui reste ici ne peut pas être détourné. |
| Aucun lien vers un antivirus en ligne dans le tableau de bord | Aucune page ne mène dehors. L'empreinte se copie. |
| SQLite, deux processus | Suffisant pour ce trafic ; le tableau de bord n'est pas dans le processus exposé. |
| Aucun service de localisation en ligne | Les adresses des visiteurs restent chez vous. |
| Fichiers de journal JSON supprimés | Deux copies auraient rendu l'effacement peu fiable. `report --format json` et la base les remplacent. |
| Conservation de 30 jours | Assez pour étudier une campagne. Allongez-la si vous pouvez le justifier. |

Les choix de la phase 2 (plusieurs leurres, entreprise fictive, estimations, campagnes) :

| Choix | Raison |
|---|---|
| HAProxy entre les visiteurs et les moteurs | Lui seul a une sortie. Cowrie et Beelzebub restent sur un réseau fermé et voient quand même les vraies adresses. |
| Des envois signés plutôt qu'un courtier de messages | Un processus de moins à faire tourner et à protéger ; le volume n'en demande pas. |
| Mots de passe dérivés d'une graine | Les leurres s'accordent sans se parler, et rien de secret n'est dans le dépôt. |
| Des poids fixés à la main plutôt qu'un modèle entraîné | Il n'existe pas de données réelles étiquetées. Des règles se lisent et se discutent. |
| « Indéterminé » comme réponse possible | Une fausse étiquette est pire que pas d'étiquette. |
| Directeur et acteur reliés par la seule base de données | Le visiteur n'attend jamais, et chacun peut échouer seul. |
| Le directeur nomme les secrets, il ne les voit jamais | On ne peut pas soutirer à un agent ce qu'il ignore. |
| Le conteneur redémarre après chaque travail, plutôt que d'être lancé par le directeur | Le lancer demanderait l'accès au moteur de conteneurs, soit tous les droits sur la machine. |
| Trois processus : outils, relais, boîte | Aucun ne détient à la fois les données des visiteurs, la clé et l'agent. |
| Un petit lecteur de SQL maison, sur des listes | Un vrai moteur de base de données serait un programme de plus exposé aux attaquants. |

## Limites connues

**Ce qui peut trahir le leurre.** La bibliothèque SSH ne propose pas les mêmes algorithmes qu'OpenSSH 9.2 :
un outil d'empreinte le voit. Les processus, la charge et les journaux bougent à peine. Un fichier
téléchargé avec `wget` est accepté mais vide. `vi`, `top` et les autres programmes en plein écran ne sont
pas interactifs. Le shell ne connaît ni les tableaux, ni `select` : une telle ligne finit en panne. De même
pour un programme ordinaire que ni le shell ni la grammaire des modèles ne connaît.
Un calcul mal écrit donne 0 au lieu d'une erreur, `reboot` dans un tube laisse d'abord finir la ligne, et une ligne trop
coûteuse s'arrête plus tôt que sur une vraie machine.

**Ce qui n'est pas enregistré.** Le contenu d'un fichier transmis par `cat >` : seulement son empreinte (SHA-256) et sa
taille. Les fichiers envoyés par `scp` ou `sftp` sont [gardés en quarantaine](captures.md), sauf au-delà des limites, quand
l'envoi s'arrête en route, ou avec `HONEY_CAPTURE_FILES=0` : seule la tentative est alors notée. Parcourir les dossiers par
`sftp` ne laisse aucune trace, à part les fichiers emportés.

**Ce que les transferts peuvent trahir.** Un fichier de plus de 256 Ko montre son vrai début, puis du remplissage, même si
sa taille et son empreinte sont justes. Un script envoyé ne fait rien quand on le lance. Le disque inventé d'un visiteur
contient 4 Mo.

**Ce que les plafonds ne couvrent pas.** Ils reposent sur des prix publiés, saisis à la main le
25 décembre 2026. Fixez aussi une limite chez le fournisseur.

**Échelle.** Un processus serveur avec un fil par connexion, 100 connexions au plus par défaut, et jusqu'à 20 processus
exécutants pour les lignes en cours. Quand davantage d'adresses font tourner des lignes lourdes, les nouveaux visiteurs
attendent quelques secondes et des lignes finissent par `Killed`.

## Non vérifié

- Aucun appel à un vrai modèle : aucune clé n'a été fournie.
- Aucun vrai hôte Proxmox ou libvirt : le code a été testé contre des simulations.
- Aucune exposition à Internet : tous les essais ont eu lieu sur localhost.
- Les analyses de la phase 2 sur de vrais attaquants : seulement sur des visiteurs simulés.
- Le directeur avec un vrai agent, sa boîte et son relais : voir [le directeur](director.md#non-vérifié).
- Les fichiers de conteneurs dans leur ensemble : la plateforme a tourné une fois à la main le 25 décembre 2026, sans le
  directeur et avant l'ajout des réglages de données personnelles et du service `clean`.
- L'enfermement des exécutants a été essayé sur x86-64 avec un seul noyau (6.18), Landlock compris. Pas sur ARM 64 bits.
- `check-prod` a passé en entier le 26 décembre 2026, dans des conteneurs sur un ordinateur personnel : jamais sur un
  serveur loué.
- Les chiffres sur les injections viennent d'un faux modèle et de cas inventés, pas de vrais visiteurs ni d'un vrai
  modèle.
