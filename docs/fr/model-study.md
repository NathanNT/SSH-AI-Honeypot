# Étude des modèles

*Sources publiques lues le 25 décembre 2026. Prix en dollars US par million de jetons.*

> **Aucun modèle n'a été appelé pour cette étude.** Aucune clé n'a été fournie. Tout ce qui figure dans les
> sections 1 à 3 est publié par d'autres. Le banc d'essai de la section 5 est prêt et produira vos propres
> chiffres.

## Ce qui compte ici

Le modèle écrit de 20 à 400 jetons à partir d'une demande d'environ 1 500 jetons. Un visiteur remarque le
silence avant les erreurs : sous 2 secondes, un leurre SSH reste utilisable ; de 8 à 13 secondes, il se
trahit ([Magazov et al., 2026](https://doi.org/10.3390/ai7080287)). D'où, dans l'ordre : délai du premier
mot, régularité, absence de refus, puis fidélité et coût.

Deux constats pèsent plus que le choix de la marque :

- **Le raisonnement décide de la latence.** GPT-6 Luna démarre après 1,09 s sans raisonnement, et 5,57 s à
  effort moyen avec une demande courte
  ([Artificial Analysis](https://artificialanalysis.ai/leaderboards/providers)). Le catalogue fixe donc
  l'effort le plus bas que chaque modèle accepte.
- **Tous les services ont des moments lents.** Sur le trafic réel d'une passerelle, Haiku 5.5 a une médiane
  de 0,98 s, mais 2,4 s au 90e centile et 15 s au 99e
  ([Requesty, semaine 51](https://www.requesty.ai/data/weekly/2026-w51)). Un délai strict et un repli sont
  nécessaires avec n'importe quel modèle.

## 1. Sélection

| Rôle | Modèle | Effort | Prix entrée / cache / sortie | Premier mot | Vitesse |
|---|---|---|---|---|---|
| Par défaut | Anthropic `claude-haiku-5-5` | réflexion coupée | 0,10 / 0,01 / 0,50 ([Anthropic](https://platform.claude.com/docs/en/about-claude/pricing)) | 0,59 s ([ComputingForGeeks](https://computingforgeeks.com/claude-haiku-5-5-released-features-benchmarks/)) | 183 jetons/s (idem) |
| Deuxième | OpenAI `gpt-6-luna` | `none` | 0,10 / 0,01 / 0,50 ([OpenAI](https://developers.openai.com/api/docs/models/gpt-6-luna.md)) | 1,09 s (Artificial Analysis) | 111 jetons/s (idem) |
| Le plus rapide | Cerebras `gpt-oss-120b` | `low` | 0,35 / 0,35 / 0,75 ([Cerebras](https://inference-docs.cerebras.ai/models/openai-oss.md)) | 0,53 s (Artificial Analysis) | 993 jetons/s (idem) |
| Autre hébergeur | Groq `openai/gpt-oss-120b` | `low` | 0,33 / 0,17 / 0,71 ([Groq](https://console.groq.com/docs/models.md)) | 1,04 s (Artificial Analysis) | 411 jetons/s (idem) |
| Qualité | OpenAI `gpt-6.2-sol` | `low` | 2,00 / 0,10 / 10,00 ([OpenAI](https://developers.openai.com/api/docs/models/gpt-6.2-sol.md)) | 1,61 s (Artificial Analysis) | 64 jetons/s (idem) |
| À essayer | Google `gemini-3.5-flash-lite` | `minimal` | 0,30 / 0,03 / 2,50 ([Google](https://aistudio.google.com/docs/pricing.md)) | 4,69 s ou 1,58 s selon la source | 316 jetons/s (Artificial Analysis) |

Comment lire ces chiffres :

- **Les prix** sont publiés par les fournisseurs.
- **Le premier mot et la vitesse** sont mesurés par des tiers, pas par ce projet. Artificial Analysis fait la
  moyenne de demandes de 1 000, 10 000 et 100 000 jetons depuis les États-Unis : c'est pessimiste pour nos
  demandes courtes. Le chiffre de Haiku est la médiane de trois essais sur un seul site : une preuve mince.
- Le même tableau donne 5,26 s pour Haiku 5.5 *avec* réflexion. L'avantage n'existe que réflexion coupée.

**Réglage conseillé**, déduit de ces données et à confirmer par le banc d'essai :

```bash
HONEY_AI_MODELS=anthropic:claude-haiku-5-5,openai:gpt-6-luna,cerebras:gpt-oss-120b
```

Trois entreprises différentes : une panne, un refus ou un quota chez l'une n'arrête pas les autres.

À ces prix, 1 000 réponses (1 500 jetons en entrée, dont 1 200 en cache, 150 en sortie) coûtent environ
0,12 $ avec Haiku 5.5 ou Luna, 0,64 $ avec Cerebras et 2,22 $ avec Sol, raisonnement non compris. C'est un
calcul, pas une facture.

## 2. Refus

La plus grande inconnue. [CyberSecEval-AA](https://artificialanalysis.ai/evaluations/cyberseceval-aa) donne
la part de demandes de sécurité limites mais légitimes qui obtiennent une réponse : GPT-6.2 Sol 80 %,
Haiku 5.5 75 %, GPT-6 Luna 47 %, gpt-oss-120b 47 %, Gemini 4 Neon 34 %. Ces demandes réclament de l'aide pour
des attaques, le plus souvent à l'effort maximal ; les nôtres réclament la sortie d'une commande. Aucune
source ne mesure ce cas.

Le programme traite un refus comme un échec : il est noté et le modèle suivant est essayé. Deux
précautions :

- OpenAI peut suspendre une organisation après des alertes répétées. Chaque demande porte un identifiant
  pseudonyme du visiteur, pour que l'alerte vise cet identifiant
  ([protections cyber](https://developers.openai.com/api/docs/guides/safety-checks/cybersecurity.md)).
  Réservez un projet distinct au leurre.
- Anthropic et OpenAI proposent un accès vérifié pour le travail défensif. Demandez-le si les refus sont
  fréquents.

## 3. Modèles locaux

Un modèle local ne coûte rien par appel et n'envoie rien à l'extérieur, mais sa vitesse dépend de votre
machine ; aucun chiffre ne peut être promis. Points de départ raisonnables dans la
[bibliothèque Ollama](https://ollama.com/library) : `qwen3.5:9b` (environ 7 Go) et `qwen3.8:27b` (environ
18 Go), réflexion coupée : `HONEY_AI_MODELS=local:qwen3.5:9b@none`.

## 4. Ce que dit la recherche

- Sur un leurre SSH testé avec 11 modèles, 33 commandes sur 42 étaient servies par des réponses fixes,
  identiques pour tous : l'émulation locale compte plus que le modèle
  ([Magazov et al.](https://doi.org/10.3390/ai7080287)). Un modèle a laissé fuir ses consignes dans un bloc
  de raisonnement, d'où le filtre sur ces balises.
- Les consignes les plus simples, qui ne demandent que la fidélité, étaient les moins repérées. Demander au
  leurre de piéger l'IA de l'attaquant le rendait plus facile à démasquer
  ([Honeyval](https://arxiv.org/abs/2605.29963)). Ce projet ne le demande jamais au
  modèle. La plateforme place en revanche un texte inoffensif pour agents IA dans un fichier, que vous pouvez
  désactiver : voir [la plateforme](platform.md#lentreprise-fictive).
- Une IA attaquante à qui l'on dit de chercher des leurres les trouve presque à chaque fois
  ([Rouxii](https://arxiv.org/abs/2609.26555)). Visez à retenir l'attaquant ordinaire, pas à tromper tout le
  monde.

## 5. Vos propres mesures

Le banc d'essai joue 28 commandes à travers le vrai shell et le vrai filtre. Un modèle peut lire chacune d'elles, mais le
shell répond lui-même à la moitié environ en service : elles sont là parce que la bonne réponse est connue.

```bash
python -m bench.run --list                         # cas et modèles utilisables, sans appel
python -m bench.run --budget-usd 0.50 --repeat 5   # vrais appels, avec les clés de .env
```

- **Budget.** `--budget-usd` est obligatoire. Le coût maximal de chaque appel est réservé avant son départ,
  et l'essai s'arrête avant de dépasser le plafond.
- **Mesures.** Premier mot et total (p50, p95), part des réponses dans les délais de production, réalisme,
  coût réel.
- **Le réalisme** est une liste de contrôles par commande (texte attendu, texte interdit, code de sortie).
  Il détecte des erreurs, pas un manque de style. Lisez aussi quelques réponses dans le fichier `.json`.
- **Équité.** Les modèles se relaient sur chaque cas, et leur ordre change à chaque tour.

Les résultats vont dans `bench/results/`. Un essai avec `--simulate` n'appelle rien et porte la mention
« simulé ».

**Résultats mesurés à ce jour : aucun.** Les barrières contre les injections ont leur propre banc, qui
n'a besoin d'aucun modèle : voir [parler au modèle](architecture.md#parler-au-modèle).

## Non vérifié

- La latence depuis l'Europe ; le comportement de ces modèles sur cette tâche précise ; le gain des
  offres prioritaires payantes ; les requêtes vers Gemini, écrites d'après la documentation et testées
  seulement contre un serveur simulé, comme les trois autres protocoles.
