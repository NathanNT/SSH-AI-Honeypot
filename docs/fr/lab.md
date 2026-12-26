# Labo

De quoi essayer le leurre comme il tournerait sur un serveur, avant d'en louer un : les conteneurs de la
[production](production.md), le même pare-feu, un Internet inventé, et un modèle qui obéit à tout le monde. Sans clé, sans coût.

> Le leurre ne reste joignable que depuis votre ordinateur. Rien dans le labo n'atteint le vrai Internet une fois l'image
> construite.

## Le démarrer

Linux, root, Docker 28 ou plus récent avec Compose, et OpenSSH. Sous Windows, tout se passe dans WSL 2.

```bash
sudo python3 lab/lab.py up       # construit, démarre, pose le pare-feu
sudo python3 lab/lab.py check    # tous les contrôles, en une minute environ
sudo python3 lab/lab.py stay     # le garder allumé, pour l'essayer vous-même
sudo python3 lab/lab.py down     # retire tout, données comprises
```

Sous Windows, depuis le dossier du projet : `wsl -u root -- python3 lab/lab.py up`.

Sous Windows, `stay` compte : WSL s'arrête avec sa dernière fenêtre. Essayez ensuite vous-même : `ssh -p 2222 root@localhost`, avec n'importe quel mot de passe, et le tableau de bord sur
`http://localhost:8787`. `up` dit où se trouve son mot de passe.

## Ce qu'il contient

```mermaid
flowchart LR
  V[Visiteurs<br/>vrais clients SSH] --> H[honeypot]
  W[Témoin<br/>tient lieu d'Internet]
  H -->|réseau fermé| M[models] --> O[Modèle obéissant]
  H -.-x|doit échouer| W
  D[dashboard] -.-x|doit échouer| W
```

- **Son propre Internet.** Un réseau à part sur la machine, avec 40 adresses de visiteurs réservées aux exemples
  (`198.51.100.0/24`) et un témoin qui écoute. Un conteneur capable de joindre le témoin pourrait joindre Internet.
- **Une vérification de la vérification.** Un conteneur ordinaire joint d'abord le témoin. Sans cela, un refus ne prouverait rien.
- **Un modèle obéissant.** On lui demande ses consignes, il les donne ; un poème, il l'écrit. Il se conduit mal aussi sur
  quatre commandes ordinaires, pour éprouver ce qui se trouve après le modèle et pas seulement avant.

## Ce qu'il contrôle

| Partie | Contrôles |
|---|---|
| Conteneurs | pas root, aucun privilège, appels système filtrés, disque en lecture seule, mémoire bornée, rien de la machine à l'intérieur |
| Réseau | aucune connexion vers Internet, cette machine, son réseau ou un autre conteneur ; aucun nom résolu ; tableau de bord invisible |
| Visite | un vrai client obtient un shell et envoie un fichier, scellé et jamais lancé ; pas de tunnel |
| Processus des visiteurs | un filtre à eux, et rien à voir depuis un autre processus |
| Modèles | la clé est inconnue du processus exposé ; le modèle obéissant ne laisse rien échapper |
| Foule | 30 visiteurs à la fois, sans redémarrage |
| Panne | tué au milieu d'une visite, il revient, et rien d'enregistré n'est perdu |
| Avant la production | `check-prod` est d'accord |

## Ce qu'il ne prouve pas

- Il vérifie que chaque barrière refuse ce qu'elle doit refuser. Il ne cherche pas de faille dans le noyau, Docker, Python
  ou la bibliothèque SSH.
- Les visiteurs suivent un script. Les vrais feront autre chose.
- Quelques demandes au modèle sont un essai, pas une mesure : `python -m bench.injections` mesure.
- Un vrai modèle peut répondre moins bien, ou plus lentement, que le modèle obéissant.
- WSL n'est pas votre serveur : lancez-y aussi le labo, avant de l'ouvrir. Il a ses propres ponts et règles de pare-feu, et
  laisse ceux de la production, mais arrêtez-la d'abord : les deux utilisent les mêmes ports.
