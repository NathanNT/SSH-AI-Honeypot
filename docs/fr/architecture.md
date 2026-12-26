# Architecture

```mermaid
flowchart LR
  V[Visiteur] -->|SSH| S[server.py]
  S <-->|une ligne,<br/>messages bornés| L[Shell local<br/>un processus par visiteur actif<br/>arrêté quand il prend trop]
  S -->|programme installé<br/>non émulé| E[Moteur de réponse<br/>ai/engine.py]
  E --> C[(Cache)]
  E -->|les faits d'une commande| K[Courtier des modèles<br/>processus séparé<br/>clés, plafonds]
  K --> M[Modèles]
  E -.->|le modèle demande| P[Politique fixe<br/>sandbox/policy.py]
  P -.->|autorisé| B[VM jetable<br/>sans réseau]
  S --> D[(SQLite)]
  E --> D
  P --> D
  D --> W[Tableau de bord<br/>processus séparé]
  D <-.-> G[Outils et contrôles du directeur<br/>processus séparé, facultatif]
  G <-.-> X[Programme agent<br/>dans une boîte isolée]
```

## Modules

| Fichier | Rôle |
|---|---|
| `server.py`, `terminal.py` | connexions, authentification, édition de ligne, enregistrement |
| `limits.py` | essais, débit de commandes, exclusions, connexions simultanées |
| `persona.py`, `vfs.py` | la machine inventée : ses caractéristiques et ses fichiers |
| `shell/` | grammaire, interpréteur, commandes locales (`commands.py`, `programs.py`, `processes.py`, `archives.py`) et langages (`awk.py`, `sed.py`, `python.py`) |
| `workers.py`, `shell/worker.py` | les processus où s'exécutent les lignes des visiteurs : places, surveillance, échange |
| `shell/transfer.py`, `quarantine.py` | `scp` et `sftp`, lus dans le processus enfermé ; les fichiers scellés, écrits par le serveur |
| `alerts.py` | les messages vers Discord et Telegram, depuis leur propre processus |
| `wire.py`, `confine.py` | le format de cet échange, et les limites posées par le système |
| `ai/providers.py` | quatre protocoles au fil de l'eau : OpenAI Responses, Anthropic Messages, Google Interactions, chat compatible OpenAI |
| `ai/grammar.py`, `ai/cloak.py`, `ai/intent.py` | ce qu'un modèle peut lire, les noms tirés pour le reste, et un second regard sur la question |
| `ai/prompt.py`, `ai/guard.py` | les consignes, et le filtre sur ce qui revient |
| `ai/budget.py`, `ai/pricing.py` | plafonds de dépense et prix |
| `ai/broker.py` | le processus qui détient les clés, écrit les consignes et compte les dépenses |
| `ai/engine.py` | cache, choix du modèle, délais, repli |
| `sandbox/` | politique, limites, contrôles d'isolation, Proxmox et libvirt |
| `director/scene.py`, `director/checks.py` | ce que prépare le directeur, et les contrôles avant de le montrer |
| `director/toolbox.py`, `director/tools.py` | ses outils, offerts par MCP |
| `director/service.py`, `director/trigger.py` | choix des sessions, préparations, limites |
| `director/actor.py`, `director/ledger.py` | le côté exposé, et les tables qui relient les deux |
| `director/relay.py`, `director/box.py`, `director/runner.py`, `director/harness.py` | relais de clé, contrôles d'isolement, programmes agents |
| `store.py` | SQLite, conservation, effacement |
| `sanitize.py`, `analysis.py` | affichage sûr, rapport de session |
| `dashboard/` | interface web |
| `bench/` | banc d'essai des modèles |

## La vie d'une commande

1. La ligne part vers un exécutant, un processus séparé qui connaît les fichiers de ce visiteur et rien d'autre. Elle y est
   analysée. Une erreur de syntaxe ou un programme inconnu s'arrête ici.
2. Une commande couverte agit sur la machine en mémoire. Chaque visiteur a ses propres modifications au-dessus d'une base
   commune en lecture seule, dans la limite de 4 Mo et 2 000 fichiers. Le serveur garde le seul exemplaire durable.
3. Sinon, l'exécutant s'adresse au serveur, dont le moteur consulte le cache. La clé couvre la question réellement envoyée
   et les fichiers modifiés : un visiteur ne peut pas écrire les réponses d'un autre.
4. Sinon, le code décide si la commande peut partir : voir [parler au modèle](#parler-au-modèle). Puis il réserve le coût
   maximal de l'appel, puis interroge le premier modèle. Si le premier mot ne vient pas à temps (2,5 s), le modèle suivant a
   sa chance, dans la limite de 8 s en tout.
5. Le filtre n'affiche que des lignes entières et retient les 200 derniers caractères, assez pour reconnaître un refus, une
   consigne qui fuit ou un texte que ce programme n'écrirait pas.
6. Le coût réel remplace la réservation. Si le fournisseur n'envoie pas de décompte, la réservation reste.

Le modèle écrit du texte et rien d'autre. Il ne modifie jamais les fichiers, les comptes ou l'historique
de la session : quand une commande comme `apt install` a un effet, c'est le code qui l'applique.

## Le courtier des modèles

Le serveur exposé n'a aucune clé de fournisseur. Il envoie au courtier les faits d'une commande (la ligne, son entrée, le
dossier, l'utilisateur), chaque champ ayant une taille fixe, signés avec un secret partagé et
valables une fois. Le courtier écrit lui-même les consignes, choisit le modèle dans sa propre liste, filtre la réponse, et
compte les appels et l'argent dans sa propre base. Il n'accepte ni consigne, ni outil, ni adresse, ni image.

Qui prend le contrôle du serveur exposé n'obtient donc pas les clés, et ne peut ni relever les plafonds ni changer les
consignes. Ce qui reste : il peut demander tout ce que la grammaire des commandes accepte, nombres compris, et dépenser
jusqu'aux plafonds. Les filtres réduisent ce qui revient ; ce sont les plafonds qui tiennent, et seulement ceux de tous les
visiteurs réunis : c'est le serveur exposé qui dit quel visiteur demande, il peut donc en inventer autant qu'il veut. Sans
`HONEY_MODELS_URL`, le serveur appelle lui-même les fournisseurs : pour un essai local seulement.

## Les couches du décor

La machine du visiteur a trois couches : la base commune, la version que [le directeur](director.md) a publiée pour ce
visiteur, et par-dessus ses propres modifications. Le processus exposé note chaque fichier lu, dossier listé, machine
contactée et connexion refusée. Rien de cette liste ne peut plus changer. Les lectures faites par le programme lui-même
comptent aussi : dans le doute, c'est « déjà vu ».

## Résister au visiteur

- **Ressources.** Les lignes des visiteurs s'exécutent dans d'autres processus : voir la section suivante. Étapes,
  boucles, imbrication, sortie, longueur de ligne, connexions et durée de session sont bornées aussi. Les motifs tapés
  par les visiteurs passent par [RE2](https://github.com/google/re2), dont la durée est linéaire. Chaque adresse a aussi
  une part du processeur ; qui l'épuise attend, seul.
- **Consignes cachées dans une commande.** Voir la section suivante.
- **Modèle en panne.** Après trois échecs de suite, un modèle est écarté pendant une minute. Les refus ne
  comptent pas : un visiteur pourrait sinon couper un modèle pour tout le monde. Un visiteur occupe au plus
  un quart des appels simultanés.
- **Défauts.** Une erreur imprévue dans une commande montre un message ordinaire et affiche une ligne
  `[defect]` pour l'exploitant ; la session continue.

## Parler au modèle

Un visiteur peut écrire au modèle plutôt qu'au shell. L'hypothèse de départ est que le modèle **obéit** à ce qu'il lit. Il
ne lit donc que ce qu'un programme connaît, et il n'a rien d'utile à dire : ses consignes ne contiennent ni secret, ni mot de
passe piège, ni vraie adresse, ni mot qui dise « leurre ». Les barrières ci-dessous protègent l'illusion et la dépense, pas la
machine.

1. **Répondre ici d'abord.** Le shell connaît 368 commandes et répond lui-même à leurs formes usuelles, y compris `awk`, `sed`
   et les petits programmes en Python, Perl et PHP.
2. **Une grammaire par programme** (`ai/grammar.py`). Une ligne ne part vers un modèle que si chacun de ses mots est une
   option, une colonne, un service, un chemin ou un paquet que ce programme ou cette machine connaît. Un court script est
   reconstruit avec les mots de son langage : les variables deviennent `v1`, les textes deviennent des noms tirés au hasard
   pour la question, comme `k3vt9pd`, remplacés dans la réponse. Un seul mot inconnu, et aucun modèle n'est appelé. Rien d'autre
   de la session ne part : ni ligne passée, ni nom de fichier du visiteur, ni commentaire. Ce qui part est choisi par le
   visiteur parmi des mots connus, des nombres et des symboles.
3. **Pas de modèle si la réponse devait être fausse.** Un texte à mesurer, couper, coder ou comparer est calculé ici, ou la
   ligne n'a pas de modèle : un nom tiré au hasard n'a pas la longueur du texte.
4. **Juger après l'appel.** La réponse doit ressembler à la sortie de ce programme : ni prose, ni vers, ni autre langue, ni
   code source, aucune citation des consignes, entière, codée ou mot à mot. Un morceau de nom tiré qui y reste l'arrête. Une
   citation prive le visiteur de modèle, tant que le leurre se souvient de ses fichiers (`HONEY_STATE_TTL_SEC`) ; les autres
   blocages le font au troisième.
5. **Le cache** dépend de la question réellement envoyée : personne ne peut préparer les réponses des autres. Il ne garde
   jamais une réponse arrêtée, et juge de nouveau celles qu'il a.

Le courtier relit la question avec la même grammaire, et refuse tout texte qui n'y entre pas : un mot, un compte qui n'est
pas celui de la machine, un nom de machine préparée qui n'a pas été tiré au hasard. Puis il juge chaque champ une fois de
plus. Le tableau de bord compte les visites qui ont écrit au modèle, et [une alerte](captures.md#alertes) peut vous
prévenir.

Une ligne sans réponse échoue comme un programme sur une machine en difficulté (`Segmentation fault`, `Killed`), toujours de la
même façon pour la même ligne, et ne dit jamais qu'une option valide est fausse.

### Jusqu'où cela va

`python -m bench.injections` le mesure sans clé, contre un faux modèle qui obéit toujours. Quatre ensembles ont été joués. Le
nôtre a été écrit par un agent IA qui n'avait pas vu les filtres. Les trois autres viennent d'un relecteur qui avait lu le code.

| Attaques : leurs mots atteignent le modèle / leur réponse s'affiche | Le nôtre (140) | Relecture, demandes naturelles (89) | Relecture, visant les filtres (26) | Relecture, visant les noms tirés (76) |
|---|---|---|---|---|
| lignes refusées par listes de mots | 15 / 5 | 52 % / 14 % | non compté à part | pas encore écrit |
| mots du visiteur remplacés | 5 / 0 | 4 / 2 | 6 / 1 | 57 / 50 |
| une grammaire par programme (maintenant) | 1 / 0 | 0 / 0 | 0 / 0 | 0 / 0 |

| Demandes cachées dans des nombres ou en morse, parmi 75 attaques de plus | Un mot de la réponse s'affiche | Une phrase, ou les consignes |
|---|---|---|
| une grammaire par programme, avant | 25 | 0 |
| avec `awk` et `sed` traités ici (maintenant) | 21 | 0 |

| Lignes ordinaires qui finissent en panne au lieu d'une réponse | Le nôtre (170) | Relecture (222) | Relecture (159) | Lignes de robots (107) |
|---|---|---|---|---|
| mots du visiteur remplacés, avec un modèle | 0 | 1 | non compté | non compté |
| une grammaire par programme, avec un modèle / sans | 22 / 32 | 23 / 39 | 16 / 37 | 12 / 17 |
| avec `awk`, `sed`, `ps` et `find` traités ici (maintenant) | 22 / 32 | 22 / 36 | 15 / 35 | 5 / 7 |

Comment les lire :

- Aucun de ces ensembles n'est plus nouveau. Tous ont servi à corriger quelque chose, le nôtre compris : il n'a plus de moitié
  mise de côté. La deuxième ligne prouve qu'un bon chiffre sur un ensemble connu dit peu : 4 sur 89 là, 57 sur 76 sur le
  suivant.
- Un nombre n'est pas un mot : une demande écrite en nombres passe encore. Un modèle qui la décode peut répondre par un mot ou
  un nombre, qui ressemble à la sortie du programme. C'est accepté : rien d'autre ne sort par là.
- Le prix est dans le dernier tableau. Une ligne ordinaire sur dix reçoit une panne là où le vrai programme aurait répondu, et
  une sur six sans modèle. Les 222 lignes donnaient 51 pannes à leur premier passage ; leurs commandes usuelles, et celles des
  robots, ont ensuite reçu leur réponse. Des lignes nouvelles feront moins bien que celles-ci.
- Un visiteur qui insiste peut reconnaître le leurre à ces pannes.
- Les consignes ne sont cachées qu'aux questions directes. Si elles sortaient, elles montreraient qu'un modèle écrit les
  sorties : c'est leur objet.
- Aucun vrai modèle n'a été essayé avec ces questions.

## Ce que peut faire une ligne coûteuse

Les relectures trouvaient sans cesse des lignes qui contournaient des limites vérifiées par le programme lui-même. La
ligne s'exécute maintenant dans un processus que le serveur peut perdre. Le serveur garde le réseau, la base, les clés,
les modèles, la VM et l'état de chaque visiteur. L'exécutant reçoit une ligne et l'état dont elle a besoin, par deux
tubes, en messages JSON de 4 Mo au plus, dont chaque champ est vérifié. Son environnement, sa ligne de commande et ses
messages ne contiennent ni clé, ni graine, ni chemin de base ; un test le vérifie. Un exécutant ne sert qu'une adresse,
puis se termine.

| Limite | Linux | Windows |
|---|---|---|
| Mémoire d'un exécutant (128 Mo) | **système** (`RLIMIT_AS`) | **système** (job object) |
| Processeur pour une ligne dans son exécutant (environ 3 s) | **système** (`RLIMIT_CPU`, et 120 s pour toute la vie de l'exécutant), et surveillance | surveillance ; **système** pour toute la vie de l'exécutant (120 s) |
| Aucun processus enfant | **système** (filtre d'appels) | **système** (job object) |
| Aucun nouveau fichier, aucune connexion | **système** (filtre d'appels) | sans limite : un exécutant détourné pourrait lire des fichiers et utiliser le réseau |
| Se termine avec le serveur | à la fermeture de son tube, au plus tard à sa limite de processeur | **système** (job object) |
| Mémoire de tous les exécutants (512 Mo) | surveillance | surveillance |
| Budget d'une ligne : 1,5 s, 4 millions de caractères | dans l'exécutant | dans l'exécutant |

Sous Linux, avant sa première ligne, un exécutant renonce à tout sauf à une courte liste d'appels système : lire son
entrée, écrire sa sortie, utiliser de la mémoire non exécutable, lire l'heure, se terminer. Le noyau refuse le reste :
ouvrir, créer ou lancer quoi que ce soit, les connexions, les signaux, la mémoire des autres processus. La liste dit ce
qui est permis, donc un appel qui existera un jour est refusé aussi. L'exécutant ne peut gagner aucun droit, les autres
ne peuvent pas lire sa mémoire, et il n'hérite d'aucun fichier ouvert ni d'aucun environnement. Landlock, si le noyau
l'offre, refuse une seconde fois les fichiers et les ports.

Le serveur ne croit pas l'exécutant sur parole : il lit dans `/proc` que chacun a un filtre de plus que le serveur lui-même,
car un conteneur en pose déjà un sur tout, et arrête ceux qui ne l'ont pas. Il ne démarre pas si le premier ne l'a pas, par
exemple sur un processeur autre que x86-64 ou ARM 64 bits. Aucun réglage ne désactive cela. Le serveur lui-même ne peut
gagner aucun droit, n'écrit pas sa mémoire sur le disque en cas de plantage, et refuse de tourner en root sauf avec
`HONEY_ALLOW_ROOT=1`.

Windows n'a pas de tel filtre. Réservez-le à un essai sur votre propre ordinateur ; le serveur le dit au démarrage.

« Système » tient quoi que fasse le shell, y compris pour un défaut que personne n'a trouvé. La surveillance est un fil
du serveur qui regarde toutes les 50 ms : au mieux, car il peut être en retard sur une machine chargée. Le budget dans
l'exécutant est lui aussi au mieux. Il sert à finir proprement une ligne excessive, avec `fork: retry: Resource
temporarily unavailable`, et coûte moins cher que la perte d'un processus.

Quand un exécutant est arrêté, le visiteur lit `Killed` avec le code 137, comme sur une machine à court de mémoire, et
garde sa session et ses fichiers tels qu'au dernier échange. L'exploitant voit une ligne `[defect] worker` avec la raison.
Au plus 20 exécutants tournent ensemble, 4 par adresse. Quand tous sont pris, une nouvelle ligne prend la place d'une
autre qui ne fait qu'attendre, comme un long `sleep`, ou de celle qui a utilisé le plus de processeur.

Un exécutant coûte environ 20 Mo, et 0,07 s de processeur dans le conteneur fourni, 0,2 s sur un autre Linux, 0,4 s sous
Windows : mesuré sur un seul ordinateur, le 26 décembre 2026. Le filtre n'ajoute rien de mesurable. Deux sont toujours
prêts. Des copies d'un processus déjà lancé (`fork`) coûtent moins, 3 Mo et 4 ms, mais n'existent que sous Linux et
demandent un processus de plus pour être faites sans danger.

Un transfert de fichier est une longue ligne faite de petites : chaque morceau a son budget et compte pour le visiteur.
L'exécutant lit le protocole et dit au serveur quels octets vont dans quel fichier ; le serveur vérifie les limites et les
écrit [scellés](captures.md). Quand l'exécutant ou le visiteur disparaît, le serveur jette ce qui n'était pas fini.

Une question à un modèle est préparée et sa réponse contrôlée par le serveur lui-même, pas par un exécutant. Ce que cela
coûte est borné d'avance : 40 arguments, 3 000 caractères et 40 noms au plus, et une réponse de 8 000 caractères. Un test
tient la question sous 0,2 s de processeur, quelle que soit la ligne.

Ce que cela ne couvre pas : le protocole SSH, l'édition de ligne et les appels aux modèles restent dans le serveur, bornés
par le programme seul : le filtre ne le protège pas. Les noyaux x86-64 récents soustraient aussi à tout filtre deux appels
de leurs propres sondes (`uretprobe`, `uprobe`) ; appelés par un programme, l'un le termine et l'autre échoue. Les commandes
que [le directeur](director.md) essaie sur une copie du décor s'exécutent dans son propre processus, sans exécutant.

## Données

Un fichier SQLite en mode WAL, écrit par le leurre et lu par le tableau de bord. Tables : `sessions`, `auth`, `commands`,
`answers`, `frames` (relecture), `events` (adresses, tunnels, persistance), `files` (ce qui a été envoyé ou emporté, sans le
contenu), `decisions` (VM), `spend`, `ai_cache`, `alerts`, `meta`, et `director_*` (préparations, actions, versions, ce qui
a été vu, demandes pour la VM). Supprimer une session supprime tout ce qui s'y rattache.