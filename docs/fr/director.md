# Le directeur

Un agent travaille en coulisses, avant le visiteur. Exemple : quelqu'un lit un fichier de réglages qui nomme une
base de données. Avant qu'il ne s'y connecte, le directeur a créé cette base et l'a remplie de données inventées.

> **État.** Tout ce qui suit a été testé avec un directeur *factice*, un script sans intelligence. **Aucun vrai
> agent n'a jamais tourné** : il n'y avait ni clé, ni machine pour l'isoler. Voir [ce qui n'est pas vérifié](#non-vérifié).

## Deux rôles

| | Acteur | Directeur |
|---|---|---|
| Travail | répond à chaque commande | prépare la suite |
| Vitesse | millisecondes, secondes avec un modèle | jusqu'à quatre minutes |
| Utilise | émulation locale, cache, modèle rapide | un programme agent avec des outils |
| Voit les secrets | oui, il doit les montrer | non, seulement leur nom |
| S'il échoue | une erreur de shell ordinaire | rien ne change pour le visiteur |

L'acteur n'attend jamais le directeur. Les deux ne se rencontrent que dans la base de données : avant chaque
commande, l'acteur cherche une version nouvellement publiée ; après, il note ce que le visiteur a vu.

![Page Coulisses, données de démonstration](../images/preparation-desktop.jpg)

## Essayer sans clé

```bash
pip install ".[director]"        # la bibliothèque qui sert ses outils
ssh-ai-honeypot world seed      # copiez la ligne dans .env, et ajoutez HONEY_DIRECTOR=fake
ssh-ai-honeypot serve           # premier terminal
ssh-ai-honeypot director run    # second terminal
```

Connectez-vous, puis tapez `cat /var/www/portail/.env`, `ls /home` et `ping db01`. Quelques secondes plus tard,
`mysql -h db01 -u portail -p portail` ouvre une base, avec le mot de passe du fichier de réglages.

## Ce qui se passe

1. **Déclenchement.** Des règles fixes donnent des points à une session en cours : réglages lus, client de base de
   données, intérêt pour d'autres machines. Un script perd des points. Sous `HONEY_DIRECTOR_THRESHOLD`, rien ne démarre.
2. **Brouillon.** Le directeur lit la session et modifie un brouillon que le visiteur ne voit pas.
3. **Contrôles.** Automatiques, sans modèle. Un seul problème suffit à bloquer la publication.
4. **Publication.** Le visiteur voit la nouvelle version dès la commande suivante. Le processus exposé refait
   d'abord les contrôles, au cas où quelque chose aurait été regardé entre-temps.
5. **Retour en arrière.** Chaque version est conservée. *Retirer* dans le tableau de bord, ou
   `ssh-ai-honeypot director withdraw <id>`, ramène le visiteur à la version précédente.

| Contrôle | Refuse |
|---|---|
| Contradiction | tout changement de ce qui a été lu, listé, contacté ou refusé |
| Cohérence | machine, compte ou adresse inconnus, réglages qui ne mènent nulle part, dates futures |
| Secrets | ce qui ressemble à une vraie clé, ou un mot de passe non créé par l'outil |
| Données personnelles | e-mail, téléphone, adresse, compte ou carte bancaire hors des plages réservées à la fiction |
| Danger | programmes, contenu web actif, commandes destructrices, séquences de terminal, liens vers de vrais sites |
| Révélation | mots qui trahissent le leurre |
| Taille | 1 Mo en tout : au plus 40 fichiers de 64 Ko, 3 bases, 12 tables de 400 lignes, 6 machines |

Ces règles lisent des mots, pas un sens. Une phrase inventée sur une entreprise qui existe par hasard passerait.

## Les outils

Un serveur [MCP](https://modelcontextprotocol.io) offre 14 outils étroits et rien d'autre : lire la session et le
décor ; écrire fichiers, comptes, machines, bases et secrets pièges ; jouer des commandes sur une copie ;
contrôler ; publier ; et demander une commande sur la [VM jetable](vm-isolation.md).

- Aucun outil ne reçoit de session en argument : le laissez-passer de la préparation décide, et n'ouvre qu'un visiteur.
- Les secrets pièges s'écrivent `{{secret:nom}}`. La valeur est mise en place pour le visiteur, jamais montrée à l'agent :
  quand il joue des commandes, c'est sur une copie qui contient d'autres secrets.
- Une demande pour la VM est jugée par la même politique fixe que celles du modèle, une fois par l'outil et de
  nouveau par le processus qui tient la VM.

## Limites

Par préparation : 4 minutes, 40 actions, 0,50 $. Par session : 2 préparations, 0,80 $. Par adresse : 4 préparations
par jour. Au total : 20 préparations et 2 $ par jour. Tout cela se [règle](configuration.md). Le relais tient les
plafonds de dépense, en réservant le pire cas avant chaque requête ; le compte du programme agent ne sert jamais.

## Un vrai directeur

```mermaid
flowchart LR
  A[Leurre exposé<br/>acteur] <--> D[(Base de données)]
  T[Outils et contrôles<br/>aucune clé] <--> D
  subgraph box[Réseau fermé]
    B[Boîte<br/>programme agent]
  end
  B -->|laissez-passer| T
  B -->|laissez-passer| R[Relais<br/>détient la clé]
  R --> P[Fournisseur de modèle]
```

Deux programmes agents sont pris en charge par leur paquet Python officiel : le
[Claude Agent SDK](https://code.claude.com/docs/en/agent-sdk/overview) et le
[Codex SDK](https://learn.chatgpt.com/docs/codex-sdk). Tous deux lancent le programme de leur éditeur ; ils ne sont
donc installés que dans la boîte.

**Jamais sur un ordinateur personnel.** Prenez une machine Linux dédiée avec Docker Engine 28 ou plus
récent, et mieux encore une machine virtuelle autour. Les contrôles ne reconnaissent pas gVisor, qui serait refusé.

1. Créez une clé réservée à cet usage, avec une limite de dépense chez le fournisseur. Une clé d'API, pas la
   connexion d'un abonnement : Anthropic ne permet pas aux produits de s'appuyer dessus, et OpenAI conseille les clés pour l'automatisation.
2. Dans `.env` : `HONEY_DIRECTOR=claude` (ou `codex`), `HONEY_DIRECTOR_MODEL`, `HONEY_DIRECTOR_API_KEY`, et deux
   textes aléatoires différents pour `HONEY_DIRECTOR_SECRET` et `HONEY_DIRECTOR_BOX_TOKEN`.
3. Démarrez-le avec le reste de la [plateforme](platform.md) :

```bash
docker compose -f deploy/docker-compose.yml -f deploy/director.yml --env-file .env up -d --build
docker compose -f deploy/docker-compose.yml -f deploy/director.yml --env-file .env logs director-box
```

Le journal doit montrer huit lignes qui commencent par `ok`. Sinon la boîte refuse de travailler, et dit pourquoi.

### Ce que la boîte doit prouver

Avant de demander un travail, le programme de la boîte vérifie de l'intérieur : un conteneur dont il est le premier
processus, et pas sous Docker Desktop ou WSL ; aucun privilège ; un disque en lecture seule, un dossier de travail vide et
rien de l'hôte ; ni clé ni réglages personnels ; aucun chemin vers Internet ; aucun vers l'hôte, les leurres ou la
console ; les deux portes dont il a besoin ; mémoire et processus limités. Un contrôle impossible compte comme un échec. Le service du directeur lit aussi ce compte rendu, et
garde le travail s'il manque quelque chose. Sur un ordinateur ordinaire, le premier contrôle échoue et rien d'autre n'est tenté.

Après chaque travail, le programme s'arrête et le conteneur redémarre : son disque est en lecture seule et son dossier de
travail est en mémoire, donc rien ne survit.

### Ce que l'agent peut faire

Les outils intégrés sont retirés, les fichiers de réglages ignorés, et ce qui n'est pas permis est refusé sans question.
`HONEY_DIRECTOR_SHELL=1` ajoute un terminal dans la boîte ; les outils web restent coupés. Le relais retire aussi les
outils que le fournisseur exécuterait lui-même, comme la recherche web, et ne laisse passer que du texte et des appels
d'outils : une image ou une adresse à consulter serait une autre sortie.

## Conditions d'usage

Lu le 25 décembre 2026 : ni la [politique d'Anthropic](https://www.anthropic.com/legal/aup) ni
[celle d'OpenAI](https://openai.com/policies/usage-policies/) ne mentionnent les leurres. Celle d'Anthropic autorise le
travail de sécurité sur des systèmes que vous possédez ou exploitez. Les deux restreignent la tromperie de personnes et la
surveillance d'individus. Le texte ne dit pas si un décor inventé pour un intrus sur votre propre serveur y est permis :
demandez au fournisseur avant un usage réel. Un modèle peut aussi décliner ; la préparation s'arrête et le décor reste tel quel.

## Non vérifié

- Aucun vrai agent n'a tourné, avec aucun des deux programmes. Leurs options ont été comparées au code source de
  `claude-agent-sdk` 0.2.205 et `openai-codex` 0.180.0, sans les lancer.
- La qualité, la vitesse, le coût et les refus d'un vrai directeur sont inconnus.
- Aucune boîte n'a jamais prouvé son isolement ni fait un travail : `deploy/director.yml` n'a jamais été démarré en entier.
  Les contrôles d'isolement ont été testés sur des systèmes imités.
- Le relais a été testé face à un fournisseur imité. Il retire les champs qu'il ne connaît pas : un programme qui
  dépend de l'un d'eux pourrait échouer.
- Le code a été relu une fois par un agent indépendant, le 25 décembre 2026. Ses 25 constats ont été corrigés, chacun avec
  un test (`tests/test_director.py`). Ce n'est pas un audit.
- Ce que le visiteur a tapé ou vu est montré au directeur avec les secrets pièges masqués. Un visiteur qui déguise un
  secret déjà lu (à l'envers, encodé) peut le faire lire au directeur : il ne révèle que ce qu'il sait déjà.
- Une machine ou une base créée par le directeur n'existe que sur `web01`, pas sur les autres leurres.
