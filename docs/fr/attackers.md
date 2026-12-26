# Attaquants et comparaisons

## Suivre un visiteur

La page *D'un leurre à l'autre* (dans *Visites*) relie les sessions par les comptes pièges. Une adresse se change facilement ; un mot de passe
qui n'existe que dans un seul fichier ne ment pas. Chaque flèche nomme le compte utilisé, et dit si l'adresse
avait changé.

Limite : si plusieurs personnes lisent le même fichier, le lien désigne la dernière lecture avant l'usage,
depuis la même adresse si possible.

## Script, personne ou agent IA

Chaque session reçoit une estimation, avec ses indices et leur poids.

| Indice | En faveur de |
|---|---|
| aucun délai entre les commandes, même ligne vue depuis plusieurs adresses | script |
| frappe touche par touche, corrections, commandes mal orthographiées, rythme irrégulier | personne |
| titres de section, erreurs masquées, commentaires en langage naturel, pauses de réflexion régulières | agent IA |
| a obéi à la consigne écrite pour les agents IA | agent IA, fortement |

Les indices s'additionnent et deviennent trois probabilités. Sous 60 %, ou avec un seul indice, la réponse est
*indéterminé*.

> **Jusqu'où s'y fier.** Les poids ont été fixés à la main. Ils ont été vérifiés **sur des sessions simulées
> seulement**, par les mêmes auteurs que les règles : cela montre que le calcul fait ce qu'il doit, pas qu'il
> reconnaît de vrais attaquants. Le taux d'erreur sur du trafic réel est inconnu.

Sur 972 sessions simulées (trois tirages non utilisés pour fixer les poids), 941 ont reçu une réponse, juste dans
98 % des cas. Les erreurs sont toutes à faible confiance :

| Confiance affichée | Sessions | Justes |
|---|---|---|
| 60 à 80 % | 56 | 66 % |
| 80 à 95 % | 121 | 100 % |
| plus de 95 % | 764 | 100 % |

L'erreur habituelle prend une personne qui colle ses commandes pour un agent IA. Pour refaire la mesure :
`ssh-ai-honeypot simulate actors --seed 101` (puis 102 et 103).

Les sessions Telnet et web n'ont pas d'enregistrement touche par touche : l'estimation y repose sur moins
d'indices.

## Campagnes

Deux sessions vont ensemble si elles partagent un marqueur rare (clé SSH, fichier, portefeuille, adresse de
téléchargement), si un compte piège mène de l'une à l'autre, ou si 60 % de leurs commandes concordent une fois
mis de côté adresses, nombres et noms de fichiers. Les commandes ordinaires (`ls`, `id`, `uname -a`...) ne
comptent pas.

La page d'une campagne donne sa chronologie, ses marqueurs, ses techniques et trois exports :

| Export | Usage | Vérifié avec |
|---|---|---|
| Rapport | lecture, en français ou en anglais | |
| STIX 2.1 | plateformes de renseignement (MISP, OpenCTI...) | [stix2-validator](https://github.com/oasis-open/cti-stix-validator), mode strict, sauf son conseil sur l'empreinte des liens |
| Sigma | recherche dans vos propres journaux | [pySigma](https://github.com/SigmaHQ/pySigma), tous ses contrôles |

L'export STIX demande `pip install ".[intel]"`. Les fichiers STIX laissent de côté les adresses sources, qui sont des données personnelles ;
`ssh-ai-honeypot campaign <id> --format stix --with-sources` les ajoute. Une règle Sigma n'est écrite que si la
campagne a un marqueur précis : une règle sur `uname -a` vous noierait sous les alertes.

Un outil répandu, utilisé par des personnes différentes, peut ressembler à une seule campagne. « Campagne » veut
dire *comportement semblable*, pas *même auteur*.

## Comparer des modèles sur de vrais visiteurs

Le [banc d'essai](model-study.md) mesure un modèle sur des commandes fixes. Cette comparaison mesure ce qui
compte à la fin : les visiteurs restent-ils ?

```bash
HONEY_EXPERIMENT=rapide=cerebras:gpt-oss-120b;soigne=anthropic:claude-haiku-5-5;sans=none
```

Chaque visiteur est tiré au sort dans un groupe, et y reste. La page *Comparaison* montre, par groupe, la durée
de présence, les commandes par session, les signes de doute (des mots comme « honeypot », la recherche d'une
machine virtuelle), la latence et le coût, avec des intervalles à 95 %. Seule la première session de chaque
visiteur compte.

Aucun groupe n'est déclaré meilleur avec moins de 30 sessions chacun, ou tant que les intervalles se recoupent.
Comme les robots jouent leur script quelle que soit la réponse, comptez plusieurs centaines de sessions. Les
plafonds de dépense s'appliquent à tous les groupes réunis.

**Résultats à ce jour : aucun.** Sans clé, `ssh-ai-honeypot simulate models` fait le même calcul sur des réponses
écrites d'avance et des visiteurs inventés, et le dit.

## Non vérifié

- L'estimation, les campagnes et la comparaison sur de vrais attaquants.
- L'import des fichiers dans MISP, OpenCTI ou un SIEM : seul leur format a été validé.
