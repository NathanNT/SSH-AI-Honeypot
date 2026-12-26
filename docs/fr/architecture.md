# Architecture

```mermaid
flowchart LR
  V[Visiteur] -->|SSH| S[server.py]
  S --> L[Shell local<br/>shell/, vfs.py, persona.py]
  L -->|programme installé<br/>non émulé| E[Moteur de réponse<br/>ai/engine.py]
  E --> C[(Cache)]
  E --> M[Modèles]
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
| `shell/` | grammaire, interpréteur, commandes locales |
| `ai/providers.py` | quatre protocoles au fil de l'eau : OpenAI Responses, Anthropic Messages, Google Interactions, chat compatible OpenAI |
| `ai/prompt.py`, `ai/guard.py` | ce que reçoit le modèle, et le filtre sur ce qu'il renvoie |
| `ai/budget.py`, `ai/pricing.py` | plafonds de dépense et prix |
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

1. La ligne est analysée. Une erreur de syntaxe ou un programme inconnu s'arrête ici.
2. Une commande couverte agit sur la machine en mémoire. Chaque visiteur a ses propres modifications
   au-dessus d'une base commune en lecture seule, dans la limite de 2 Mo et 2 000 fichiers.
3. Sinon, le moteur consulte le cache. La clé couvre la commande, son entrée, l'utilisateur, le dossier, les
   fichiers modifiés et les lignes tapées avant : un visiteur ne peut pas écrire les réponses d'un autre.
4. Sinon, il réserve le coût maximal de l'appel, puis interroge le premier modèle. Si le premier mot ne
   vient pas à temps (2,5 s), le modèle suivant a sa chance, dans la limite de 8 s en tout.
5. Le filtre retient les 48 derniers caractères pendant que le texte arrive, assez pour reconnaître un
   refus, une consigne qui fuit ou la marque de fin avant de l'afficher.
6. Le coût réel remplace la réservation. Si le fournisseur n'envoie pas de décompte, la réservation reste.

Le modèle écrit du texte et rien d'autre. Il ne modifie jamais les fichiers, les comptes ou l'historique
de la session : quand une commande comme `apt install` a un effet, c'est le code qui l'applique.

## Les couches du décor

La machine du visiteur a trois couches : la base commune, la version que [le directeur](director.md) a publiée pour ce
visiteur, et par-dessus ses propres modifications. Le processus exposé note chaque fichier lu, dossier listé, machine
contactée et connexion refusée. Rien de cette liste ne peut plus changer. Les lectures faites par le programme lui-même
comptent aussi : dans le doute, c'est « déjà vu ».

## Résister au visiteur

- **Ressources.** Étapes, boucles, imbrication, sortie, mémoire, longueur de ligne, connexions et durée de
  session sont bornées. Les motifs tapés par les visiteurs passent par
  [RE2](https://github.com/google/re2), dont la durée est linéaire.
  Par-dessus, `meter.py` donne à chaque ligne un budget : 1,5 seconde de processeur et 4 millions de caractères lus,
  développés ou écrits, comptés avant que le texte soit construit. Au-delà, la ligne se termine par `fork: retry: Resource
  temporarily unavailable`. Chaque adresse a aussi une part du processeur ; qui l'épuise attend, seul.
- **Consignes cachées dans une commande.** Le texte du visiteur est envoyé comme donnée JSON, jamais mêlé
  aux consignes. Le filtre bloque une marque aléatoire et tout extrait des règles de 32 lettres, quels que
  soient la casse et les espaces.
- **Modèle en panne.** Après trois échecs de suite, un modèle est écarté pendant une minute. Les refus ne
  comptent pas : un visiteur pourrait sinon couper un modèle pour tout le monde. Un visiteur occupe au plus
  un quart des appels simultanés.
- **Défauts.** Une erreur imprévue dans une commande montre un message ordinaire et affiche une ligne
  `[defect]` pour l'exploitant ; la session continue.

## Données

Un fichier SQLite en mode WAL, écrit par le leurre et lu par le tableau de bord. Tables : `sessions`,
`auth`, `commands`, `answers`, `frames` (relecture), `events` (adresses, tunnels, persistance),
`decisions` (VM), `spend`, `ai_cache`, `meta`, et `director_*` (préparations, actions, versions, ce qui a été vu,
demandes pour la VM). Supprimer une session supprime tout ce qui s'y rattache.
