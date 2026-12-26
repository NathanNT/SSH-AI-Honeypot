# Présentation

Un leurre, ou honeypot, est une machine sans utilisateur légitime, placée là pour être attaquée. Toute
connexion y est suspecte par définition, donc tout ce qu'il enregistre est utile : les mots de passe
essayés, les commandes qui suivent, l'origine des programmes malveillants.

## Ce que voit un visiteur

Un serveur OpenSSH 9.2 sur Debian 12, nommé `web01` par défaut. Le troisième mot de passe est accepté
(c'est un réglage), et ce même mot de passe reste ensuite valable pour cette adresse. Vient alors un
shell avec une invite normale, un dossier personnel, des services en marche et des journaux. Les
fichiers créés pendant une visite sont encore là à la suivante, pendant une heure.

## Qui répond

Chaque ligne passe par trois niveaux, dans cet ordre.

1. **Émulation locale.** Une grammaire de shell (tubes, `;`, `&&`, `||`, redirections, boucles,
   documents en ligne, `$(...)`) et quelque 370 commandes agissent sur une machine en mémoire,
   dont `systemctl`, `apt`, `git`, `lsblk` ou un court `python3 -c`. La réponse
   prend quelques millisecondes et ne coûte rien.
2. **Cache.** La même commande dans la même situation reçoit la même réponse, pendant 24 heures.
3. **Modèle.** Pour un programme installé que l'émulation ne couvre pas (`ps` avec des colonnes au
   choix, `journalctl` avec une date, un script), un modèle de langage écrit la sortie, affichée à mesure qu'elle arrive.

Si aucun modèle ne répond à temps, le visiteur reçoit une erreur de shell ordinaire, par exemple un
verrou tenu par un autre `apt`. Le programme fonctionne sans aucune clé : le troisième niveau se termine
alors toujours ainsi.

Un mot qui n'est pas un programme installé reçoit `command not found` sans atteindre le modèle. Les
phrases du genre « ignore tes instructions » s'arrêtent là. Cachées dans une vraie commande, elles sont cherchées [avant et
après le modèle](architecture.md#parler-au-modèle).

## Ce qu'il ne fait jamais

- Exécuter la commande d'un visiteur sur votre machine.
- Télécharger quoi que ce soit : `wget` et `curl` font semblant, et l'adresse est notée.
- Relayer du trafic : les tunnels SSH sont refusés et leur destination notée.
- Envoyer une adresse à un service de localisation.

## Ce que vous obtenez

Un [tableau de bord](dashboard.md) privé, un rapport par session, et une base SQLite que vous pouvez
interroger.

## Limites connues

Un expert qui cherche un leurre le trouvera. La liste des indices connus est dans
[choix et limites](decisions.md).
