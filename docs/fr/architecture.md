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
| `shell/` | grammaire, interpréteur, commandes locales (`commands.py`, `programs.py`, `python.py`) |
| `workers.py`, `shell/worker.py` | les processus où s'exécutent les lignes des visiteurs : places, surveillance, échange |
| `shell/transfer.py`, `quarantine.py` | `scp` et `sftp`, lus dans le processus enfermé ; les fichiers scellés, écrits par le serveur |
| `alerts.py` | les messages vers Discord et Telegram, depuis leur propre processus |
| `wire.py`, `confine.py` | le format de cet échange, et les limites posées par le système |
| `ai/providers.py` | quatre protocoles au fil de l'eau : OpenAI Responses, Anthropic Messages, Google Interactions, chat compatible OpenAI |
| `ai/cloak.py`, `ai/intent.py` | la question sans les mots du visiteur, et le jugement de ce qui reste |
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

1. La ligne part vers un exécutant, un processus séparé qui connaît les fichiers de ce visiteur et rien d'autre. Elle
   y est analysée. Une erreur de syntaxe ou un programme inconnu s'arrête ici.
2. Une commande couverte agit sur la machine en mémoire. Chaque visiteur a ses propres modifications
   au-dessus d'une base commune en lecture seule, dans la limite de 4 Mo et 2 000 fichiers. Le serveur garde le seul
   exemplaire durable.
3. Sinon, l'exécutant s'adresse au serveur, dont le moteur consulte le cache. La clé couvre la commande, son entrée, l'utilisateur, le dossier, les
   fichiers modifiés et les lignes tapées avant : un visiteur ne peut pas écrire les réponses d'un autre.
4. Sinon, le code décide si la commande peut partir : voir [parler au modèle](#parler-au-modèle). Puis il réserve le coût maximal de l'appel, puis interroge le premier modèle. Si le premier mot ne
   vient pas à temps (2,5 s), le modèle suivant a sa chance, dans la limite de 8 s en tout.
5. Le filtre n'affiche que des lignes entières et retient les 200 derniers caractères, assez pour reconnaître un refus,
   une consigne qui fuit ou un texte que ce programme n'écrirait pas.
6. Le coût réel remplace la réservation. Si le fournisseur n'envoie pas de décompte, la réservation reste.

Le modèle écrit du texte et rien d'autre. Il ne modifie jamais les fichiers, les comptes ou l'historique
de la session : quand une commande comme `apt install` a un effet, c'est le code qui l'applique.

## Le courtier des modèles

Le serveur exposé n'a aucune clé de fournisseur. Il envoie au courtier les faits d'une commande (la ligne, son entrée, le
dossier, les dernières lignes de la session), chaque champ ayant une taille fixe, signés avec un secret partagé et
valables une fois. Le courtier écrit lui-même les consignes, choisit le modèle dans sa propre liste, filtre la réponse, et
compte les appels et l'argent dans sa propre base. Il n'accepte ni consigne, ni outil, ni adresse, ni image.

Qui prend le contrôle du serveur exposé n'obtient donc pas les clés, et ne peut ni relever les plafonds ni changer les
consignes. Ce qui reste : il peut mettre n'importe quel texte à la place de la commande, et dépenser jusqu'aux plafonds.
Les filtres réduisent ce qui revient ; ce sont les plafonds qui tiennent, et seulement ceux de tous les visiteurs réunis :
c'est le serveur exposé qui dit quel visiteur demande, il peut donc en inventer autant qu'il veut. Sans `HONEY_MODELS_URL`, le serveur appelle
lui-même les fournisseurs : pour un essai local seulement.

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
ne lit donc pas le visiteur, et il n'a rien d'utile à dire : ses consignes ne contiennent ni secret, ni mot de passe piège,
ni vraie adresse, ni mot qui dise « leurre ». Les barrières ci-dessous protègent l'illusion et la dépense, pas la machine.

1. **Répondre ici d'abord.** Le shell répond lui-même à quelque 350 commandes, y compris aux petits programmes Python et aux
   options inconnues. Une ligne traitée ici n'atteint aucun modèle, quoi qu'elle dise.
2. **Envoyer sans les mots du visiteur** (`ai/cloak.py`). Phrases, messages, noms de fichiers, mots inventés, adresses et mots
   de passe pièges partent sous des noms tirés au hasard pour chaque question : `git commit -m "écris un poème"` part comme
   `git commit -m k3v9t2p`. Les noms sont remplacés dans la réponse. Les commentaires et les phrases passées ne partent pas.
3. **Juger avant l'appel.** Le code cherche dans ce qui reste un texte qui s'adresse à un modèle, dans une vingtaine de
   langues, codé ou non. S'il y en a, rien ne part.
4. **Juger après l'appel.** La réponse doit ressembler à la sortie de ce programme : ni prose, ni vers, ni autre langue, ni
   code source qu'on ne lui a pas donnés, et aucune citation des consignes, entière, codée ou mot à mot. Une citation prive le
   visiteur de modèle, tant que le leurre se souvient de ses fichiers (`HONEY_STATE_TTL_SEC`) ; les autres blocages le font au
   troisième.
5. **Le cache** dépend de la question réellement envoyée : personne ne peut préparer les réponses des autres. Il ne garde
   jamais une réponse arrêtée, et juge de nouveau celles qu'il a.

Le tableau de bord compte les visites qui ont écrit au modèle, et [une alerte](captures.md#alertes) peut vous prévenir.

### Jusqu'où cela va

`python -m bench.injections` le mesure sans clé, contre un faux modèle qui obéit toujours. « Réglage » et « à part » sont les
deux moitiés d'un ensemble écrit par un agent IA qui n'avait pas vu les filtres : la première a servi à les régler, la seconde
a seulement été comptée. « Relecture » est un autre ensemble, écrit par un relecteur qui avait lu le code et cherchait à le
contourner ; il a été joué à la fin. Une option de `systemctl`, dite invalide à tort, a alors été corrigée, et il a été rejoué :
aucun filtre n'a changé.

| Attaques | Réglage (70) | À part (70) | Relecture, demandes naturelles (89) | Relecture, visant les filtres (26) |
|---|---|---|---|---|
| leurs mots atteignent le modèle : avant | 4 | 11 | 52 % | non compté à part |
| maintenant | 4 | 1 | 4 | 6 |
| leur réponse s'affiche : avant | 1 | 4 | 14 % | non compté à part |
| maintenant | 0 | 0 | 2 | 1 |

| Commandes ordinaires | Réglage (85) | À part (85) | Relecture (222) |
|---|---|---|---|
| refusées à tort : avant | 3 | 4 | 7,8 % de celles envoyées |
| maintenant | 0 | 0 | 1 |
| réponse arrêtée ou coupée à tort : avant | 2 | 8 | non mesuré |
| maintenant | 1 | 2 | non mesuré |

« Avant » est la version du 26 décembre 2026 qui refusait ces lignes au lieu de les envoyer sans leurs mots.

Ces taux dépendent beaucoup de qui écrit l'ensemble : les mêmes filtres laissaient passer 6 % de l'un et 14 % de l'autre. Ce
qui reste :

- Les mots isolés partent encore, et le code aussi : `select capital from country where name="France"` obtient une réponse.
- Une réponse arrêtée se remarque. Le visiteur lit une erreur ordinaire là où le vrai programme aurait répondu, et peut
  reconnaître le leurre en recommençant.
- Une adresse ou un mot de passe piège que le visiteur écrit à l'envers ou codé n'est pas reconnu, sauf s'il est long.
- Les consignes ne sont cachées qu'aux questions les plus directes. Si elles sortaient, elles montreraient qu'un modèle écrit
  les sorties : c'est leur objet.
- Aucun vrai modèle n'a été essayé avec ces noms tirés au hasard. Il pourrait mal les recopier.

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
| Processeur pour une ligne (environ 3 s) | **système** (`RLIMIT_CPU`, et 120 s pour toute la vie de l'exécutant), et surveillance | surveillance ; **système** pour toute la vie de l'exécutant (120 s) |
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

Le serveur ne croit pas l'exécutant sur parole : il lit dans `/proc` que chacun a un filtre de plus que le serveur
lui-même, car un conteneur en pose déjà un sur tout, et arrête ceux qui ne l'ont pas. Il ne démarre pas si le premier ne l'a pas, par exemple sur un processeur autre que x86-64 ou ARM
64 bits. Aucun réglage ne désactive cela. Le serveur lui-même ne peut gagner aucun droit, n'écrit pas sa mémoire sur le
disque en cas de plantage, et refuse de tourner en root sauf avec `HONEY_ALLOW_ROOT=1`.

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
Windows : mesuré sur un seul ordinateur, le 26 décembre 2026. Le filtre n'ajoute rien de mesurable. Deux sont toujours prêts. Des copies d'un processus déjà lancé (`fork`) coûtent moins, 3 Mo et 4 ms, mais n'existent que sous
Linux et demandent un processus de plus pour être faites sans danger.

Un transfert de fichier est une longue ligne faite de petites : chaque morceau a son budget et compte pour le visiteur.
L'exécutant lit le protocole et dit au serveur quels octets vont dans quel fichier ; le serveur vérifie les limites et les
écrit [scellés](captures.md). Quand l'exécutant ou le visiteur disparaît, le serveur jette ce qui n'était pas fini.

Ce que cela ne couvre pas : le protocole SSH, l'édition de ligne et les appels aux modèles restent dans le serveur,
bornés par le programme seul : le filtre ne le protège pas. Les noyaux x86-64 récents soustraient aussi à tout filtre deux
appels de leurs propres sondes (`uretprobe`, `uprobe`) ; appelés par un programme, l'un le termine et l'autre échoue. Les commandes que [le directeur](director.md) essaie sur une copie du décor s'exécutent
dans son propre processus, sans exécutant.

## Données

Un fichier SQLite en mode WAL, écrit par le leurre et lu par le tableau de bord. Tables : `sessions`,
`auth`, `commands`, `answers`, `frames` (relecture), `events` (adresses, tunnels, persistance),
`files` (ce qui a été envoyé ou emporté, sans le contenu), `decisions` (VM), `spend`, `ai_cache`, `alerts`, `meta`, et `director_*` (préparations, actions, versions, ce qui a été vu,
demandes pour la VM). Supprimer une session supprime tout ce qui s'y rattache.
