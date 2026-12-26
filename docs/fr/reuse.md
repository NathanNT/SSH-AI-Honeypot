# Ce qui existe déjà, et ce qui est réutilisé

*Vérifié dans le code et la documentation des projets le 25 décembre 2026.*

La règle : utiliser un projet existant partout où il fait le travail, et n'écrire que ce qui est propre à
celui-ci.

## Projets examinés

| Projet | Licence | Dernière version | Ce qu'il couvre |
|---|---|---|---|
| [Cowrie](https://github.com/cowrie/cowrie) | BSD-3-Clause | 3.1.13, 21 décembre 2026 | SSH et Telnet, shell émulé, SFTP, événements JSON, enregistrements de terminal, relais vers un [groupe de VM](https://github.com/cowrie/cowrie/blob/main/docs/BACKEND_POOL.rst), [mode LLM](https://github.com/cowrie/cowrie/blob/main/docs/LLM.rst) expérimental |
| [Beelzebub](https://github.com/beelzebub-labs/beelzebub) | GPL-3.0 | 3.10.3, 23 décembre 2026 | leurres SSH, HTTP, TCP, Telnet et MCP décrits en YAML, réponses fixes ou écrites par un modèle (OpenAI, Ollama) |
| [T-Pot](https://github.com/telekom-security/tpotce) | GPL-3.0 | 24.04.1, décembre 2024 | plus de vingt leurres avec des tableaux de bord Elastic ; demande 8 à 16 Go de mémoire et 128 Go de disque |
| [Galah](https://github.com/0x4D31/galah) | Apache-2.0 | 1.1.1, juillet 2025 | leurre web auquel répond un modèle |
| [SNARE et Tanner](https://github.com/mushorg/snare) | GPL-3.0 | 2018 et 2020 | leurre web ; plus actif |
| [LiteLLM](https://github.com/BerriAI/litellm) | MIT, sauf son dossier `enterprise` | 1.115.1, 25 décembre 2026 | une interface unique vers de nombreux fournisseurs de modèles |
| [Lecteur asciinema](https://github.com/asciinema/asciinema-player) | Apache-2.0 | 3.19.0, novembre 2026 | relecture de terminal dans un navigateur |

## Décisions

| Besoin | Décision |
|---|---|
| Telnet, et SSH pour une large exposition | **Réutiliser Cowrie**, comme capteur séparé. Dix ans d'usage réel, SFTP et Telnet que ce projet n'a pas. |
| HTTP et autres services | **Réutiliser Beelzebub**, comme capteur séparé. Il tourne comme un programme à part, non modifié : sa licence GPL ne s'étend donc pas à ce code. |
| SSH auquel répond un modèle | **Garder le moteur de ce projet**, voir plus bas. |
| Passage vers une VM | **Garder le contrôle de ce projet**, voir plus bas. |
| Accès aux modèles | **Garder quatre petits clients.** LiteLLM reste utilisable comme service séparé, par le fournisseur `compat`. |
| Relecture du terminal | **Garder le petit lecteur.** |
| Tableau de bord et rapport de session | **Écrits ici** : aucun projet examiné ne réunit coût des modèles, décisions de passage en VM et rapport par session. |

Les deux capteurs sont branchés : voir [plusieurs leurres, une console](platform.md).
[HAProxy](https://www.haproxy.org) se tient devant eux, et transmet la vraie adresse du visiteur.

Les exports de campagne réutilisent aussi des bibliothèques existantes : `stix2` (OASIS, BSD-3-Clause) pour
écrire, `stix2-validator` et `pySigma` (LGPL-2.1) pour vérifier. La validation des événements utilise
`jsonschema` (MIT).

Pour une large exposition, préférez Cowrie : son code a rencontré bien plus d'attaquants. Le shell de ce projet a été
examiné plusieurs fois les 25 et 26 décembre 2026, et chaque fois de nouvelles lignes le bloquaient ou le saturaient, dont
une courte qui prenait un gigaoctet de mémoire. Compter à l'intérieur du programme n'a pas suffi. Les lignes s'exécutent
maintenant dans des processus séparés dont la mémoire, et sous Linux le processeur, sont limités par le système : une ligne
d'un genre que personne n'a encore trouvé devrait coûter un `Killed` à son auteur, pas le service. [Ce qui est garanti, et
par qui](architecture.md#ce-que-peut-faire-une-ligne-coûteuse), diffère entre Linux et Windows. La couche SSH n'a pas ce
filet : supposez que des défauts restent, et gardez la limite de mémoire des conteneurs fournis.

[Le directeur](director.md) s'appuie sur le paquet officiel `mcp` (MIT) pour ses outils, et pilote le Claude Agent SDK
(MIT, sous les conditions commerciales d'Anthropic) ou le Codex SDK (Apache-2.0) plutôt qu'une boucle maison. Les deux
derniers apportent le programme de leur éditeur : ils ont été évalués d'après leur code et leur documentation, jamais lancés ici.

## Pourquoi garder du code

**Le moteur SSH.** Cowrie utilise soit son shell émulé, soit son mode LLM, pas les deux : avec le second,
chaque commande est un appel payant à un seul modèle, reçu d'un bloc, sans plafond de dépense, ni cache, ni
second modèle. Le cœur de ce projet est justement la chaîne *local, puis cache, puis modèle* dans une même
session. Il doit aussi savoir si une ligne est une seule commande simple, ce que seul l'analyseur du shell
peut dire. Beelzebub choisit ses réponses par expression régulière sur la ligne entière, sans fichiers ni
tubes.

**Le contrôle de la VM.** Le relais de Cowrie donne au visiteur une VM entière : toute commande s'exécute.
C'est un excellent outil pour un autre but. Ici, il a été décidé qu'une politique fixe accepte quelques
commandes et refuse le reste, sur une VM sans carte réseau, alors que le groupe de VM de Cowrie repose sur un
réseau filtré.

**Les clients de modèles.** Ils représentent quelque 300 lignes. LiteLLM est un paquet d'environ 57 Mo avec 27
dépendances directes, pour un programme exposé aux attaquants et qui détient des clés. Ses paquets publiés
ont été [compromis en mars 2026](https://docs.litellm.ai/blog/security-update-march-2026) pour voler
exactement ce genre de secret.

**Le lecteur.** Celui d'asciinema interprète toutes les séquences d'échappement, c'est son but, et a besoin
de WebAssembly. Ici, les enregistrements sont écrits par des attaquants : les séquences sont retirées côté
serveur, et la page ne reçoit que du texte. Sa politique de sécurité stricte n'autorise pas WebAssembly.

## Crédits

L'émulation locale a été écrite pour ce projet, sans code de Cowrie ni de Beelzebub. L'idée de l'empreinte
des clients vient de [HASSH](https://github.com/salesforce/hassh). Le contour de la carte vient de
[Natural Earth](https://www.naturalearthdata.com), dans le domaine public, par
[world-atlas](https://github.com/topojson/world-atlas) (ISC, mention dans `ssh_ai_honeypot/dashboard/world.LICENSE.txt`). Les polices du tableau de bord,
IBM Plex Sans et IBM Plex Mono, viennent de [IBM Plex](https://github.com/IBM/plex) (OFL 1.1). Elles sont livrées avec leur
licence et jamais demandées à un autre site. Les noms de techniques appartiennent à
[MITRE ATT&CK](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/).
