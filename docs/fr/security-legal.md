# Sécurité et droit

*Ces notes aident à se poser les bonnes questions. Elles ne remplacent pas un avis juridique.*

## Avant d'exposer le leurre

- [ ] La machine ne contient rien d'autre : ni fichier personnel, ni clé, ni accès à un autre système.
- [ ] Elle ne peut pas joindre votre réseau personnel ou professionnel. Vérifiez-le depuis la machine.
- [ ] Le trafic sortant est limité au fournisseur de modèle, au DNS, aux mises à jour, et à `discord.com` ou
  `api.telegram.org` si vous voulez des alertes.
- [ ] Votre propre accès SSH utilise un autre port, par clé uniquement, réservé à votre adresse.
- [ ] Le leurre tourne sous Linux sans droits root, ou dans le conteneur fourni. Jamais sous Windows : rien n'y écarte
  les visiteurs des fichiers et du réseau.
- [ ] Le tableau de bord n'est joignable que par un tunnel.
- [ ] La clé du fournisseur n'est connue que [du courtier](install.md#garder-les-clés-à-part), et appartient à un projet distinct, avec sa propre limite chez le fournisseur.
- [ ] Votre hébergeur autorise les leurres. Certains les interdisent ou réagissent aux signalements.
- [ ] `ssh-ai-honeypot check-prod`, lancé là où tournera le leurre, dit `ok` à chaque ligne.
- [ ] Vous savez tout arrêter rapidement.

## Ce qui reste à risque

- **Une faille dans une bibliothèque.** Le protocole SSH est traité par paramiko, exposé à des données
  hostiles. Tenez-le à jour, et comptez sur le fait que la machine est sacrifiable.
- **Votre adresse devient connue.** Les attaquants partagent des listes de leurres, et peuvent se venger par
  saturation.
- **La VM**, si vous l'activez : voir [l'isolation de la VM](vm-isolation.md).
- **Le modèle parle.** Les filtres arrêtent la plupart des tentatives de le faire parler en son nom, pas toutes : voir
  [les chiffres](architecture.md#parler-au-modèle). Le visiteur reconnaît alors le leurre, et peut dépenser jusqu'aux
  plafonds.
- **Le processus du serveur SSH.** Il n'a pas de filtre d'appels système : seuls les exécutants en ont un. Une faille de
  paramiko donne à un attaquant ce que ce processus peut atteindre, d'où le conteneur, le réseau fermé et `check-prod`.
- **Ce que détient le processus exposé.** Qui en prend le contrôle obtient les données enregistrées et les secrets
  pièges, et peut dépenser jusqu'aux plafonds du courtier. Les clés de fournisseur ne sont hors d'atteinte que si le
  courtier tourne à part.

- **Le code de ce projet.** Il a été relu plusieurs fois par des agents indépendants, les 25 et 26 décembre 2026, et
  leurs constats corrigés (`tests/test_hostile.py`, `tests/test_budget.py`, `tests/test_workers.py`). Chaque relecture a
  trouvé du nouveau : attendez-vous à ce qu'il en reste. Le dernier changement, qui exécute les lignes des
  visiteurs dans des processus séparés, a des tests automatiques mais aucune relecture indépendante. Le filtre d'appels système, le courtier et les barrières contre les injections non plus. Sous Windows, un exécutant détourné est moins enfermé que sous
  Linux : voir [ce que peut faire une ligne coûteuse](architecture.md#ce-que-peut-faire-une-ligne-coûteuse). Ce n'est pas un audit professionnel.

## Les fichiers envoyés par des intrus

Le leurre [garde ce que les visiteurs envoient](captures.md), codé, dans `HONEY_QUARANTINE_DIR`. Rien ne l'ouvre, mais vous
le détenez.

- **Ce peut être un programme malveillant.** N'extrayez un fichier que sur une machine isolée, jamais sur la vôtre, et
  supprimez-le ensuite. Détenir ou transmettre des outils d'attaque sans motif légitime est une infraction dans plusieurs
  pays, dont la France (article 323-3-1 du code pénal).
- **Ce peut être illégal à détenir**, comme des images d'abus. Ne l'ouvrez pas, ne le copiez pas, ne le partagez pas.
  Arrêtez-vous et signalez-le : voir plus bas.
- **Ce peut être les données de quelqu'un**, volées ailleurs. La durée de conservation et `forget` s'y appliquent comme au
  reste.
- **Cela prend de la place.** Les limites ne valent que pour la quarantaine : donnez-lui son propre volume.
- Excluez `HONEY_QUARANTINE_DIR` des dossiers synchronisés et des sauvegardes que vous ne maîtrisez pas.

Si vous n'en voulez pas, réglez `HONEY_CAPTURE_FILES=0`.

## Modèle de menace du directeur

[Le directeur](director.md) est un agent qui lit un texte écrit par un attaquant. La règle : supposer qu'il lui obéit.

| Si l'attaquant lui fait... | Ce qui l'arrête |
|---|---|
| dire un secret piège ou une clé | il n'en connaît aucun : des repères pour les secrets, un laissez-passer au lieu de la clé |
| lire la session d'un autre visiteur | le laissez-passer n'ouvre qu'un visiteur ; aucun outil ne reçoit de session |
| sortir de sa boîte | réseau fermé, aucun privilège, disque en lecture seule ; sans isolement, pas de démarrage |
| faire sortir des données par le fournisseur | le relais retire les outils du fournisseur et toute adresse à consulter |
| dépenser de l'argent | plafonds tenus par le relais : préparation, jour ; nombre de préparations par session, adresse et jour |
| exécuter quelque chose sur la VM | la même politique fixe que pour le modèle, jugée deux fois |
| montrer un contenu dangereux, ou avouer le leurre | contrôles avant publication, refaits par le processus exposé |
| agir sur les systèmes du visiteur | aucun outil ne le fait, et rien de ce qu'il écrit ne peut être un programme ou un lien actif |

Ce qui reste : une faille du moteur de conteneurs ou du noyau permettrait à un agent manipulé, muni d'un terminal,
d'atteindre la machine qui l'héberge, d'où une machine dédiée. Qui prendrait le contrôle du processus exposé pourrait
écrire de fausses versions dans la base partagée ; il ne changerait que ce que voient les visiteurs de ce leurre. Les
listes de mots des contrôles peuvent être contournées par un auteur déterminé. La session envoyée au fournisseur peut contenir des données personnelles.

## Ce que le programme garantit par construction

Les commandes n'agissent qu'en mémoire. Aucun téléchargement, aucun relais, aucun interpréteur. Un fichier envoyé est
scellé et jamais lu. Ces
propriétés ont des tests automatiques, dont un qui interdit tout accès au réseau pendant `wget`, `curl` et
leurs semblables.

## Données personnelles (RGPD)

Une adresse IP est une donnée personnelle ; un mot de passe, un nom de compte ou une commande peuvent
l'être aussi. Si vous êtes dans l'Union européenne, ou si vous observez des personnes qui y sont, le RGPD
s'applique probablement. Il ne vise pas une activité strictement personnelle ou domestique, mais un serveur
ouvert à tout Internet entre difficilement dans cette exception.

| Sujet | À considérer |
|---|---|
| Base légale | L'intérêt légitime (article 6.1.f). Le considérant 49 cite la sécurité des réseaux. Écrivez votre raisonnement. |
| Minimisation | `HONEY_STORE_PASSWORDS=hash` ou `none`, `HONEY_ANONYMIZE_IP=1` si vous n'avez pas besoin du détail. |
| Conservation | 30 jours par défaut. En France, la CNIL [recommande six mois à un an](https://www.cnil.fr/fr/la-cnil-publie-une-recommandation-relative-aux-mesures-de-journalisation) pour les journaux de sécurité en général. |
| Droits | `ssh-ai-honeypot forget <ip>` efface une adresse, dans le fichier aussi (données écrasées). Avec des adresses tronquées, il efface tout le réseau. Avec plusieurs leurres, [chacun garde ses propres données](platform.md#données-personnelles-sur-chaque-leurre) : effacez là-bas aussi. Vos sauvegardes restent à votre charge. |
| Registre | Ajoutez le leurre à votre registre des traitements (article 30). |
| Sous-traitant | Un fournisseur de modèle reçoit les commandes tapées, les fichiers présents et les sorties récentes. L'adresse du visiteur est remplacée avant l'envoi, mais une commande peut contenir elle-même des données personnelles. Vérifiez le contrat, la conservation et les transferts hors de l'UE. Un modèle local évite la question. |
| Alertes | Discord ou Telegram reçoivent l'adresse du visiteur et les noms des fichiers envoyés. `HONEY_ANONYMIZE_IP=1` tronque l'adresse. |
| Sécurité | Base lisible par son seul propriétaire, tableau de bord privé. Chiffrez le disque. |

Le programme demande à OpenAI et à Google de ne pas conserver les demandes (`store: false`). Chaque
fournisseur peut tout de même les garder un temps pour détecter les abus, selon ses conditions.

## Droit pénal

- Enregistrer les attaques contre sa propre machine est généralement admis. Riposter ne l'est pas : ne vous
  connectez pas à la machine d'un attaquant, et n'essayez pas ailleurs un mot de passe trouvé ici.
- Ne faites pas de publicité pour le leurre dans le but de pousser quelqu'un à l'infraction.
- N'ouvrez pas les adresses enregistrées depuis votre propre ordinateur. Elles peuvent servir des programmes
  malveillants ou des contenus illicites.
- Si vous trouvez un contenu illicite ou les signes d'une compromission chez un tiers, signalez-le : en
  France, [PHAROS](https://www.internet-signalement.gouv.fr) pour les contenus et le
  [CERT-FR](https://www.cert.ssi.gouv.fr/contact/) pour les incidents.
- Avant de publier des données, retirez adresses et mots de passe : beaucoup viennent de victimes.

Si le leurre sert une entreprise, associez d'abord son délégué à la protection des données et son équipe
réseau.
