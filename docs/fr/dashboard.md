# Tableau de bord

```bash
ssh-ai-honeypot demo          # facultatif : sessions inventées
ssh-ai-honeypot dashboard     # http://127.0.0.1:8787
```

## Pages

| Page | Contenu |
|---|---|
| Vue d'ensemble | sessions en cours, activité sur 24 heures, qui a répondu aux commandes, carte, commandes les plus tapées |
| Sessions | recherche par adresse, compte ou commande |
| Une session | relecture, techniques, indicateurs, commandes et leur sortie, connexions tentées, décisions de VM, export |
| Parcours | visiteurs suivis d'un leurre à l'autre |
| Campagnes | groupes de sessions semblables, chronologie, exports |
| Identifiants | mots de passe, comptes et couples les plus essayés |
| Réponses IA | latence (p50, p95), jetons et coût par modèle, plafonds, derniers échecs |
| Comparaison | groupes de modèles comparés sur de vrais visiteurs |
| Passages en VM | chaque décision et son motif |
| Données | capteurs, conservation, effacement d'une adresse, suppression de la démonstration |

Une session en cours est suivie en direct. La relecture raccourcit les pauses de plus de deux secondes.
Le bouton de langue passe du français à l'anglais.

Les pages *Parcours*, *Campagnes* et *Comparaison*, ainsi que l'estimation « Qui est-ce ? », sont expliquées
dans [attaquants et comparaisons](attackers.md).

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
