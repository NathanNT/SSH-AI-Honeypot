# Tableau de bord

```bash
ssh-ai-honeypot dashboard          # http://127.0.0.1:8787
ssh-ai-honeypot dashboard --demo   # le même, sur des visiteurs inventés
```

`--demo` se sert de sa propre base, `demo.db`, à côté de la vraie, qui n'est pas ouverte. Pour mêler des visiteurs inventés
à votre base, lancez `ssh-ai-honeypot demo` ; `demo --remove` les retire.

## Quatre entrées

Chacune répond à une question.

| Entrée | Question | Contenu |
|---|---|---|
| Veille | Quelqu'un est-il là ? Que faut-il regarder ? | les visiteurs présents, avec la fin de leur écran ; les visites des dernières 24 heures qui sortent de l'ordinaire, et pourquoi |
| Visites | Qui était-ce, et que voulait-il ? | toutes les visites, avec leur rythme ; les passages d'un leurre à l'autre ; les campagnes ; les fichiers reçus |
| Tendances | Que voit-on revenir ? | activité, provenance, commandes, identifiants essayés, comparaison de modèles |
| Leurre | Le leurre va-t-il bien ? | points à voir, dépense, réponses IA, passages en VM, [coulisses](director.md), données et effacement |

Une règle vaut partout : **en ambre, ce que le visiteur a tapé ; en gris, ce que le leurre a répondu.** Le seul autre
usage de l'ambre signale la page ou l'élément choisi.

La police dit la même chose : à chasse fixe pour ce que la machine ou le visiteur a écrit (commandes, sorties, adresses,
comptes, dates), ordinaire pour les mots du tableau de bord.

« Dans le leurre » veut dire : connecté, ou en train de lire le site. Ceux qui essaient encore des mots de passe sont
comptés à part.

« Aucune alerte » porte sur la dépense, les appels aux modèles et les leurres distants. Le tableau de bord est un programme
séparé : il ne voit pas si le leurre de la même machine s'est arrêté. La page *Leurre* donne la date de sa dernière visite.
Un leurre distant qui devrait tourner et se tait lève une alerte ; un leurre que vous avez désactivé, non.

## Ce qui mérite un regard

La veille choisit par des règles fixes, sans modèle. Une visite y apparaît dès 2 points :

| Signe | Points |
|---|---|
| gravité élevée, fichier envoyé, compte piège utilisé, décor préparé pour elle, consigne pour agents IA suivie | 3 |
| gravité moyenne, probablement un agent IA | 2 |
| probablement un humain, plus de dix minutes | 1 |

Une visite en cours n'y figure pas : elle est au-dessus, avec son écran. Les visites d'une même campagne comptent pour une. Une visite absente de cette liste reste dans *Visites* : une attaque
discrète peut y échapper. Au-delà de 1 000 visites avec commandes en un jour, les plus anciennes ne sont pas examinées, et
la page le dit.

## Le récit d'une session

La page d'une session raconte la visite : l'arrivée, ce que le visiteur a fait dans l'ordre, ce que le directeur a préparé
pour lui, puis son départ. Choisissez une commande : l'écran revient à ce moment. Une session en cours s'allonge toute seule.

*Fichiers reçus* liste ce que les visiteurs ont envoyé, avec son empreinte et ce qu'il en est advenu, jamais son contenu :
voir [fichiers reçus](captures.md).

Les titres du récit viennent de la commande la plus parlante de chaque étape. Ils décrivent ce qu'elle cherche à faire, pas
si elle a réussi. Les pièces, dessous, donnent chaque commande avec sa sortie.

La relecture s'ouvre sur la commande la plus parlante, déjà choisie dans le récit. « Lire du début » rejoue toute la
visite. Elle raccourcit les pauses de plus de deux secondes. *D'un leurre à l'autre*, *Campagnes*, *Comparaison* et
l'estimation « Qui est-ce ? » sont expliqués dans [attaquants et comparaisons](attackers.md).

Le thème, clair ou sombre, suit celui du système. En bas de chaque page, vous pouvez en imposer un, et choisir français ou
anglais.

## Écrans

Captures réelles du tableau de bord, rempli de données de démonstration : les visiteurs sont inventés, et
les chiffres des modèles aussi.

![La veille : données de démonstration](../images/overview-desktop.jpg)

![Une session : données de démonstration](../images/session-desktop.jpg)

| Page | Ordinateur | Téléphone |
|---|---|---|
| Veille | [ordinateur](../images/overview-desktop.jpg) | [téléphone](../images/overview-mobile.jpg) |
| Toutes les visites | [ordinateur](../images/sessions-desktop.jpg) | [téléphone](../images/sessions-mobile.jpg) |
| Une session | [ordinateur](../images/session-desktop.jpg) | [téléphone](../images/session-mobile.jpg) |
| Une session en cours | [ordinateur](../images/live-desktop.jpg) | [téléphone](../images/live-mobile.jpg) |
| D'un leurre à l'autre | [ordinateur](../images/journeys-desktop.jpg) | [téléphone](../images/journeys-mobile.jpg) |
| Campagnes | [ordinateur](../images/campaigns-desktop.jpg) | [téléphone](../images/campaigns-mobile.jpg) |
| Une campagne | [ordinateur](../images/campaign-desktop.jpg) | [téléphone](../images/campaign-mobile.jpg) |
| Fichiers reçus | [ordinateur](../images/files-desktop.jpg) | [téléphone](../images/files-mobile.jpg) |
| Tendances | [ordinateur](../images/trends-desktop.jpg) | [téléphone](../images/trends-mobile.jpg) |
| Identifiants | [ordinateur](../images/credentials-desktop.jpg) | [téléphone](../images/credentials-mobile.jpg) |
| Comparaison | [ordinateur](../images/comparison-desktop.jpg) | [téléphone](../images/comparison-mobile.jpg) |
| État du leurre | [ordinateur](../images/decoy-desktop.jpg) | [téléphone](../images/decoy-mobile.jpg) |
| Réponses IA | [ordinateur](../images/answers-desktop.jpg) | [téléphone](../images/answers-mobile.jpg) |
| Passages en VM | [ordinateur](../images/vm-desktop.jpg) | [téléphone](../images/vm-mobile.jpg) |
| Coulisses | [ordinateur](../images/director-desktop.jpg) | [téléphone](../images/director-mobile.jpg) |
| Une préparation | [ordinateur](../images/preparation-desktop.jpg) | [téléphone](../images/preparation-mobile.jpg) |
| Une version arrêtée | [ordinateur](../images/stopped-desktop.jpg) | [téléphone](../images/stopped-mobile.jpg) |
| Données | [ordinateur](../images/data-desktop.jpg) | [téléphone](../images/data-mobile.jpg) |

En anglais : [fichiers reçus](../images/files-english.jpg). Thème clair : [veille](../images/overview-light.jpg), [une session](../images/session-light.jpg).

## Rapport de session

Il est calculé par des règles fixes, sans modèle : même session, même rapport, aucun coût, et un visiteur
ne peut pas l'influencer par des mots bien choisis. Il donne l'intention probable, les techniques
[MITRE ATT&CK](https://attack.mitre.org) avec la commande qui prouve chacune, et les indicateurs :
adresses, domaines, URL, empreintes de fichiers, clés SSH, portefeuilles, empreinte du client (HASSH).

Les noms suivent le site tel qu'il était le 25 décembre 2026 : *Stealth* et *Defense Impairment* y ont
remplacé *Defense Evasion*, et T1562 est devenu T1685 et T1686.

Les règles reconnaissent des motifs connus. Une commande discrète ou originale peut leur échapper : lisez
la relecture.

Exports : JSON pour un outil, Markdown pour une personne. Les adresses du fichier Markdown sont
neutralisées (`hxxp://evil[.]example`).

## Carte

Les positions viennent d'un fichier sur votre disque, jamais d'un service en ligne. Téléchargez une base
gratuite, comme [DB-IP City Lite](https://db-ip.com/db/download/ip-to-city-lite), au format `.mmdb`, réglez
`HONEY_GEOIP_DB` et installez le complément : `pip install ".[geoip]"`. Seules les nouvelles sessions
reçoivent une position. Une position est approximative, et un attaquant passe souvent par la machine de
quelqu'un d'autre.

## Protections

- Écoute sur localhost. Une autre adresse exige `HONEY_DASH_ALLOW_REMOTE=1` et un mot de passe choisi.
- Mot de passe conservé sous forme d'empreinte scrypt ; cinq échecs bloquent une adresse cinq minutes.
- Sessions de 8 heures, gardées en mémoire ; un redémarrage déconnecte tout le monde.
- Chaque modification porte un jeton anti-falsification, et les requêtes d'un autre site sont refusées.
- Les noms d'hôte sont vérifiés, contre le détournement de DNS.
- Le texte des visiteurs est échappé, les caractères de contrôle et invisibles sont montrés sous la forme
  `<ESC>` ou `<U+202E>`, et le navigateur n'exécute que le fichier de script du tableau de bord. Des tests
  placent un texte hostile dans chaque champ.
