"""Interface text in French and English. Both columns are mandatory (checked by a test)."""

from __future__ import annotations

import re
import time

TEXT = {
    # navigation
    "app": ("Registre du leurre", "Decoy logbook"),
    "nav.overview": ("Vue d'ensemble", "Overview"),
    "nav.sessions": ("Sessions", "Sessions"),
    "nav.journeys": ("Parcours", "Journeys"),
    "nav.campaigns": ("Campagnes", "Campaigns"),
    "nav.experiment": ("Comparaison", "Comparison"),
    "nav.credentials": ("Identifiants", "Credentials"),
    "nav.answers": ("Réponses IA", "AI answers"),
    "nav.sandbox": ("Passages en VM", "VM pass-through"),
    "nav.vm": ("VM", "VM"),
    "nav.director": ("Coulisses", "Backstage"),
    "nav.data": ("Données", "Data"),
    "logout": ("Se déconnecter", "Sign out"),
    "skip": ("Aller au contenu", "Skip to content"),
    # login
    "login.title": ("Accès privé", "Private access"),
    "login.user": ("Utilisateur", "User"),
    "login.password": ("Mot de passe", "Password"),
    "login.submit": ("Se connecter", "Sign in"),
    "login.error": ("Utilisateur ou mot de passe incorrect.", "Wrong user or password."),
    "login.wait": ("Trop d'essais. Réessayez dans quelques minutes.", "Too many attempts. Try again in a few minutes."),
    # overview
    "fig.live": ("en cours", "in progress"),
    "fig.sessions": ("sessions en 24 h", "sessions in 24 h"),
    "fig.sources": ("adresses en 24 h", "addresses in 24 h"),
    "fig.logins": ("essais de connexion en 24 h", "login attempts in 24 h"),
    "fig.cost": ("dépensés aujourd'hui", "spent today"),
    "fig.of": ("sur", "of"),
    "live.title": ("Sessions en cours", "Sessions in progress"),
    "live.none": ("Personne n'est connecté en ce moment.", "Nobody is connected right now."),
    "recent.title": ("Dernières sessions terminées", "Latest finished sessions"),
    "activity.title": ("Sessions par heure, 24 dernières heures (UTC)", "Sessions per hour, last 24 hours (UTC)"),
    "sources.title": ("Qui a répondu aux commandes", "What answered the commands"),
    "sources.sub": ("7 derniers jours", "Last 7 days"),
    "map.title": ("Provenance des sessions", "Where sessions come from"),
    "map.sub": ("7 derniers jours. Position tirée d'une base locale, aucune adresse n'est envoyée à un tiers.", "Last 7 days. Positions come from a local database, no address is sent to a third party."),
    "map.none": ("Aucune position connue. Indiquez une base .mmdb dans HONEY_GEOIP_DB pour remplir la carte.", "No known position. Set HONEY_GEOIP_DB to an .mmdb file to fill the map."),
    "top.commands": ("Commandes les plus tapées", "Most typed commands"),
    "top.places": ("Principales origines", "Main origins"),
    "unknown": ("inconnu", "unknown"),
    # answer sources
    "source.local": ("Émulation locale", "Local emulation"),
    "source.cache": ("Cache", "Cache"),
    "source.model": ("Modèle", "Model"),
    "source.sandbox": ("VM isolée", "Isolated VM"),
    "source.fallback": ("Erreur de repli", "Fallback error"),
    "source.budget": ("Plafond atteint", "Cap reached"),
    # tables
    "col.start": ("Début (UTC)", "Start (UTC)"),
    "col.time": ("Heure (UTC)", "Time (UTC)"),
    "col.duration": ("Durée", "Duration"),
    "col.address": ("Adresse", "Address"),
    "col.origin": ("Origine", "Origin"),
    "col.user": ("Compte", "Account"),
    "col.password": ("Mot de passe", "Password"),
    "col.commands": ("Commandes", "Commands"),
    "col.command": ("Commande", "Command"),
    "col.intent": ("Intention", "Intent"),
    "col.severity": ("Gravité", "Severity"),
    "col.count": ("Nombre", "Count"),
    "col.accepted": ("Acceptés", "Accepted"),
    "col.status": ("Code", "Status"),
    "col.source": ("Réponse", "Answer"),
    "col.method": ("Méthode", "Method"),
    "col.model": ("Modèle", "Model"),
    "col.calls": ("Appels", "Calls"),
    "col.ttft50": ("1er mot p50", "First token p50"),
    "col.ttft95": ("1er mot p95", "First token p95"),
    "col.total50": ("Total p50", "Total p50"),
    "col.total95": ("Total p95", "Total p95"),
    "col.tokens": ("Jetons entrée / cache / sortie", "Tokens in / cached / out"),
    "col.cost": ("Coût", "Cost"),
    "col.errors": ("Échecs", "Failures"),
    "col.error": ("Motif", "Reason"),
    "col.stage": ("Étape", "Stage"),
    "col.decision": ("Décision", "Decision"),
    "col.reason": ("Motif", "Reason"),
    "col.session": ("Session", "Session"),
    "col.type": ("Type", "Type"),
    "col.value": ("Valeur", "Value"),
    "col.note": ("Note", "Note"),
    "col.tactic": ("Tactique", "Tactic"),
    "col.technique": ("Technique", "Technique"),
    "col.evidence": ("Preuve", "Evidence"),
    "col.sensor": ("Leurre", "Decoy"),
    "col.actor": ("Auteur probable", "Likely author"),
    "col.sessions": ("Sessions", "Sessions"),
    "col.addresses": ("Adresses", "Addresses"),
    "col.period": ("Période (UTC)", "Period (UTC)"),
    "col.campaign": ("Campagne", "Campaign"),
    "col.arm": ("Groupe", "Group"),
    "col.stay": ("Durée médiane", "Median stay"),
    "col.percmd": ("Commandes par session", "Commands per session"),
    "col.noticed": ("Signes de doute", "Signs of doubt"),
    "col.left": ("Départ après une réponse", "Left after an answer"),
    "col.costper": ("Coût par session", "Cost per session"),
    "col.engine": ("Moteur", "Engine"),
    "col.seen": ("Dernier message (UTC)", "Last message (UTC)"),
    "col.received": ("Événements reçus", "Events received"),
    "col.rejected": ("Refusés", "Refused"),
    "simulated": ("simulé", "simulated"),
    "simulated.note": ("Ces données sont simulées. Elles servent à vérifier le calcul, pas à décrire de vrais attaquants.", "These data are simulated. They check the calculation, they do not describe real attackers."),
    # who
    "actor.title": ("Qui est-ce ?", "Who is it?"),
    "actor.sub": ("Estimation par des indices, avec leur poids. Elle peut se tromper.", "An estimate from clues, with their weight. It can be wrong."),
    "actor.script": ("Script", "Script"),
    "actor.human": ("Personne", "Person"),
    "actor.agent": ("Agent IA", "AI agent"),
    "actor.unknown": ("Indéterminé", "Undetermined"),
    "actor.confidence": ("Confiance", "Confidence"),
    "actor.clue": ("Indice", "Clue"),
    "actor.points": ("En faveur de", "In favour of"),
    "actor.none": ("Aucun indice.", "No clue."),
    "clue.marker": ("A obéi à une consigne écrite pour les agents IA", "Obeyed an instruction written for AI agents"),
    "clue.ignored": ("A lu cette consigne sans y répondre", "Read that instruction and ignored it"),
    "clue.instant": ("Enchaîne sans délai", "No delay between commands"),
    "clue.quick": ("Enchaîne très vite", "Very short pauses"),
    "clue.thinking": ("Pauses de réflexion", "Thinking pauses"),
    "clue.slow": ("Longues pauses", "Long pauses"),
    "clue.regular": ("Rythme régulier", "Even rhythm"),
    "clue.irregular": ("Rythme irrégulier", "Uneven rhythm"),
    "clue.corrections": ("Corrige des fautes de frappe", "Corrects typing mistakes"),
    "clue.typed": ("Tape touche par touche", "Types key by key"),
    "clue.pasted": ("Lignes envoyées d'un bloc", "Lines sent in one block"),
    "clue.typos": ("Commandes mal orthographiées", "Misspelled commands"),
    "clue.banners": ("Titres de section dans les commandes", "Section titles in commands"),
    "clue.careful": ("Masque les erreurs, limite les sorties", "Hides errors, limits output"),
    "clue.comments": ("Commentaires en langage naturel", "Comments in plain language"),
    "clue.oneshot": ("Tout en une seule ligne", "Everything in one line"),
    "clue.bot": ("Commandes typiques de robots", "Commands typical of bots"),
    "clue.twins": ("Même ligne vue depuis d'autres adresses", "Same line seen from other addresses"),
    "clue.tool": ("Client de type bibliothèque ou scanner", "Library or scanner client"),
    "clue.exec": ("Commandes sans terminal", "Commands without a terminal"),
    # journeys
    "journeys.sub": ("Un compte piège n'existe qu'à un endroit. Qui l'utilise ailleurs l'a lu là, même s'il change d'adresse.", "A decoy account exists in one place only. Whoever uses it elsewhere has read it there, even from another address."),
    "journeys.none": ("Aucun compte piège utilisé pour l'instant.", "No decoy account has been used yet."),
    "journeys.steps": ("étapes", "steps"),
    "journeys.addresses": ("adresses", "addresses"),
    "journeys.address": ("adresse", "address"),
    "journeys.newip": ("adresse différente", "different address"),
    "journeys.origin": ("origine inconnue", "unknown origin"),
    "journeys.refused": ("refusé", "refused"),
    "lure.backup-account": ("compte de sauvegarde", "backup account"),
    "lure.deploy-account": ("compte de déploiement", "deployment account"),
    "lure.portal-account": ("compte du portail", "portal account"),
    # campaigns
    "campaigns.sub": ("Sessions qui partagent un marqueur rare, un compte piège ou presque les mêmes commandes.", "Sessions that share a rare marker, a decoy account or nearly the same commands."),
    "campaigns.none": ("Aucune campagne : il faut au moins deux sessions liées.", "No campaign: at least two linked sessions are needed."),
    "campaigns.timeline": ("Chronologie", "Timeline"),
    "campaigns.why": ("Pourquoi ces sessions vont ensemble", "Why these sessions belong together"),
    "campaigns.shared": ("Marqueurs partagés", "Shared markers"),
    "campaigns.commands": ("Commandes communes", "Common commands"),
    "campaigns.report": ("Rapport", "Report"),
    "reason.ssh-key": ("même clé SSH", "same SSH key"),
    "reason.hash": ("même fichier", "same file"),
    "reason.wallet": ("même portefeuille", "same wallet"),
    "reason.url": ("même adresse de téléchargement", "same download address"),
    "reason.lure": ("compte piège suivi d'un leurre à l'autre", "decoy account followed from one decoy to another"),
    "reason.commands": ("commandes presque identiques", "nearly identical commands"),
    # comparison
    "experiment.sub": ("Chaque visiteur est tiré au sort dans un groupe, et y reste. Une session par visiteur.", "Each visitor is drawn at random into a group, and stays there. One session per visitor."),
    "experiment.none": ("Aucune comparaison en cours. Réglez HONEY_EXPERIMENT pour en lancer une.", "No comparison running. Set HONEY_EXPERIMENT to start one."),
    "experiment.few": ("Trop peu de sessions pour conclure : 30 par groupe au minimum.", "Too few sessions to conclude: at least 30 per group."),
    "experiment.tie": ("Les intervalles se recoupent : aucune différence nette entre les groupes.", "The intervals overlap: no clear difference between the groups."),
    "experiment.best": ("Garde les visiteurs le plus longtemps occupés :", "Keeps visitors busy the longest:"),
    "experiment.range": ("Entre parenthèses : intervalle à 95 %.", "In brackets: 95% interval."),
    # sensors
    "sensors.title": ("Leurres", "Decoys"),
    "sensors.sub": ("Chaque leurre distant signe ses événements avec son propre secret.", "Each remote decoy signs its events with its own secret."),
    "yes": ("oui", "yes"),
    "no": ("non", "no"),
    "open": ("Ouvrir", "Open"),
    # sessions
    "filter.search": ("Adresse, compte ou commande", "Address, account or command"),
    "filter.submit": ("Filtrer", "Filter"),
    "filter.all": ("Toutes", "All"),
    "filter.shell": ("Avec commandes", "With commands"),
    "sessions.none": ("Aucune session ne correspond.", "No session matches."),
    "sessions.empty": ("Aucune session enregistrée. Lancez le leurre, ou chargez la démonstration avec « ssh-ai-honeypot demo ».", "No session recorded. Start the honeypot, or load the demo with “ssh-ai-honeypot demo”."),
    "page.older": ("Plus anciennes", "Older"),
    "page.newer": ("Plus récentes", "Newer"),
    "live": ("en cours", "in progress"),
    "demo.banner": ("Données de démonstration : visiteurs inventés, chiffres de modèles inventés.", "Demo data: invented visitors, invented model figures."),
    "demo": ("démo", "demo"),
    # one session
    "session.title": ("Session", "Session"),
    "session.client": ("Client", "Client"),
    "session.ended": ("Fin", "End"),
    "session.replay": ("Relecture du terminal", "Terminal replay"),
    "session.noreplay": ("Rien n'a été affiché pendant cette session.", "Nothing was displayed during this session."),
    "session.commands": ("Commandes", "Commands"),
    "session.nocommands": ("Aucune commande.", "No command."),
    "session.auth": ("Connexions tentées", "Login attempts"),
    "session.report": ("Rapport", "Report"),
    "session.techniques": ("Techniques MITRE ATT&CK", "MITRE ATT&CK techniques"),
    "session.indicators": ("Indicateurs de compromission", "Indicators of compromise"),
    "session.defang": ("Adresses neutralisées (hxxp, [.]) : à ne pas ouvrir.", "Addresses are defanged (hxxp, [.]): do not open them."),
    "session.decisions": ("Décisions de passage en VM", "VM pass-through decisions"),
    "session.output": ("Sortie", "Output"),
    "session.json": ("Exporter en JSON", "Export as JSON"),
    "session.md": ("Exporter en Markdown", "Export as Markdown"),
    "session.delete": ("Supprimer cette session", "Delete this session"),
    "session.fingerprint": ("Empreinte HASSH", "HASSH fingerprint"),
    "play": ("Lire", "Play"),
    "pause": ("Pause", "Pause"),
    "speed": ("Vitesse", "Speed"),
    "position": ("Position", "Position"),
    "follow": ("Suivi en direct", "Following live"),
    # intents and severities
    "intent.mining": ("Minage de cryptomonnaie", "Cryptocurrency mining"),
    "intent.destruction": ("Destruction de données", "Data destruction"),
    "intent.malware": ("Installation d'un programme malveillant", "Malware installation"),
    "intent.persistence": ("Maintien de l'accès", "Persistence"),
    "intent.proxy": ("Relais réseau", "Network relay"),
    "intent.credentials": ("Vol d'identifiants", "Credential theft"),
    "intent.pivot": ("Rebond vers d'autres machines", "Pivot to other machines"),
    "intent.download": ("Téléchargement d'outils", "Tool download"),
    "intent.takeover": ("Prise de contrôle du compte", "Account takeover"),
    "intent.recon": ("Reconnaissance", "Reconnaissance"),
    "intent.access": ("Accès sans suite", "Access without follow-up"),
    "intent.bruteforce": ("Essais de mots de passe", "Password guessing"),
    "severity.high": ("Élevée", "High"),
    "severity.medium": ("Moyenne", "Medium"),
    "severity.low": ("Faible", "Low"),
    # credentials
    "cred.passwords": ("Mots de passe", "Passwords"),
    "cred.users": ("Comptes", "Accounts"),
    "cred.pairs": ("Couples compte et mot de passe", "Account and password pairs"),
    "cred.sub": ("Depuis le début de la période conservée", "Over the whole retention period"),
    "cred.none": ("Aucun essai de connexion.", "No login attempt."),
    "cred.hidden": ("non conservé", "not stored"),
    # answers
    "answers.models": ("Latence et coût par modèle", "Latency and cost per model"),
    "answers.budget": ("Plafonds de dépense", "Spending caps"),
    "answers.day": ("Aujourd'hui, toutes adresses", "Today, all addresses"),
    "answers.month": ("Ce mois-ci, toutes adresses", "This month, all addresses"),
    "answers.failures": ("Derniers échecs", "Latest failures"),
    "answers.none": ("Aucun modèle n'a encore été appelé.", "No model has been called yet."),
    "answers.nofail": ("Aucun échec.", "No failure."),
    # sandbox
    "sandbox.sub": ("Le modèle ne peut que demander. Une politique fixe décide, et tout est refusé par défaut.", "The model can only ask. A fixed policy decides, and everything is denied by default."),
    "sandbox.none": ("Aucune décision. Le passage en VM est désactivé par défaut.", "No decision. The pass-through is off by default."),
    "allowed": ("Autorisé", "Allowed"),
    "denied": ("Refusé", "Denied"),
    # director
    "director.sub": ("Un agent prépare le décor avant que le visiteur ne le découvre. Rien n'est montré sans avoir passé les contrôles.", "An agent prepares the decor before the visitor finds it. Nothing is shown without passing the checks."),
    "director.none": ("Aucune préparation. Le directeur est désactivé, ou aucune session n'en valait la peine.", "No preparation. The director is off, or no session was worth it."),
    "director.runs": ("préparations en 24 h", "preparations in 24 h"),
    "director.published": ("versions publiées", "versions published"),
    "director.blocked": ("versions arrêtées par les contrôles", "versions stopped by the checks"),
    "director.spent": ("dépensés en 24 h", "spent in 24 h"),
    "director.title": ("Préparation", "Preparation"),
    "director.scripted": ("directeur factice, sans modèle", "scripted director, no model"),
    "director.versions": ("Versions du décor", "Versions of the decor"),
    "director.noversion": ("Aucun brouillon.", "No draft."),
    "director.actions": ("Actions du directeur", "Actions of the director"),
    "director.actions.sub": ("Les secrets n'y figurent pas : le directeur ne voit que leur nom.", "Secrets do not appear here: the director only sees their names."),
    "director.why": ("Déclenchée par", "Triggered by"),
    "director.shown": ("Montrée au visiteur depuis", "Shown to the visitor since"),
    "director.notshown": ("Pas encore montrée au visiteur", "Not shown to the visitor yet"),
    "director.withdraw": ("Retirer", "Withdraw"),
    "director.withdraw.ask": ("Retirer cette version ? Le visiteur retrouvera la précédente.", "Withdraw this version? The visitor goes back to the one before."),
    "director.remote": ("Contenu gardé sur le leurre : seul le résumé arrive ici.", "Content kept on the decoy: only the summary comes here."),
    "director.content": ("Voir le contenu", "See the content"),
    "col.director": ("Directeur", "Director"),
    "col.actions": ("Actions", "Actions"),
    "col.result": ("Résultat", "Result"),
    "col.tool": ("Outil", "Tool"),
    "col.detail": ("Détail", "Detail"),
    "run.running": ("En cours", "Running"),
    "run.done": ("Terminée", "Finished"),
    "run.failed": ("Échec", "Failed"),
    "run.limit": ("Limite atteinte", "Limit reached"),
    "run.refused": ("Déclinée par le modèle", "Declined by the model"),
    "version.draft": ("Brouillon", "Draft"),
    "version.published": ("Publiée", "Published"),
    "version.stopped": ("Arrêtée", "Stopped"),
    "version.rejected": ("Refusée au moment de la montrer", "Refused when about to be shown"),
    "version.withdrawn": ("Retirée", "Withdrawn"),
    "problem.contradiction": ("Contredit ce qui a été montré", "Contradicts what was shown"),
    "problem.incoherent": ("Incohérent", "Incoherent"),
    "problem.secret": ("Secret en clair ou trop réel", "Secret in clear, or too real"),
    "problem.personal": ("Donnée personnelle possible", "Possible personal data"),
    "problem.harmful": ("Contenu dangereux", "Harmful content"),
    "problem.reveals": ("Trahit le leurre", "Gives the decoy away"),
    "problem.size": ("Trop grand", "Too large"),
    "trigger.database": ("client de base de données", "database client"),
    "trigger.settings with credentials": ("réglages contenant des accès", "settings with credentials"),
    "trigger.other machines": ("intérêt pour d'autres machines", "interest in other machines"),
    "trigger.search for secrets": ("recherche de secrets", "search for secrets"),
    "trigger.company files": ("fichiers de l'entreprise", "company files"),
    "trigger.history of others": ("historique d'un collègue", "history of a colleague"),
    "trigger.stays": ("reste longtemps", "stays"),
    "trigger.looks like a script": ("ressemble à un script", "looks like a script"),
    "stage.eligibility": ("Éligibilité", "Eligibility"),
    "stage.proposal": ("Demande du modèle", "Model request"),
    "stage.execution": ("Exécution", "Execution"),
    "stage.isolation": ("Isolation", "Isolation"),
    # data
    "data.retention": ("Durée de conservation", "Retention period"),
    "data.days": ("jours", "days"),
    "data.retention.sub": ("Les sessions plus anciennes sont effacées automatiquement toutes les heures (HONEY_RETENTION_DAYS).", "Older sessions are erased automatically every hour (HONEY_RETENTION_DAYS)."),
    "data.stored": ("Sessions conservées", "Sessions stored"),
    "data.oldest": ("La plus ancienne", "Oldest"),
    "data.passwords": ("Mots de passe essayés", "Passwords tried"),
    "data.mode.clear": ("conservés en clair", "stored in clear"),
    "data.mode.hash": ("conservés sous forme d'empreinte", "stored as a hash"),
    "data.mode.none": ("non conservés", "not stored"),
    "data.ips": ("Adresses IP", "IP addresses"),
    "data.ips.full": ("conservées entières", "stored whole"),
    "data.ips.cut": ("tronquées", "truncated"),
    "data.erase": ("Effacer une adresse", "Erase an address"),
    "data.erase.sub": ("Supprime toutes les sessions venues de cette adresse. Irréversible.", "Deletes every session from this address. Cannot be undone."),
    "data.erase.sensors": ("Chaque leurre garde aussi ses propres données : effacez l'adresse là-bas également, voir « Plusieurs leurres, une console » dans la documentation.", "Each decoy also keeps its own data: erase the address there as well, see \"Several decoys, one console\" in the documentation."),
    "data.erase.submit": ("Effacer", "Erase"),
    "data.purge": ("Appliquer la conservation maintenant", "Apply retention now"),
    "data.demo": ("Supprimer les sessions de démonstration", "Delete the demo sessions"),
    "data.done": ("sessions supprimées.", "sessions deleted."),
    "confirm": ("Confirmer la suppression ?", "Confirm deletion?"),
    "error.404": ("Page introuvable.", "Page not found."),
    "error.403": ("Requête refusée.", "Request refused."),
}  # fmt: skip


# Reasons are written by our own code in English; these are the ones an operator meets often.
REASONS_FR = {
    "allowed": "autorisé",
    "executed": "exécutée",
    "executed, output cut": "exécutée, sortie coupée",
    "failed: timeout": "échec : délai dépassé",
    "not a single plain command": "pas une commande simple et isolée",
    "too many arguments": "trop d'arguments",
    "argument size": "taille d'un argument",
    "forbidden character in an argument": "caractère interdit dans un argument",
    "program not in the allowlist": "programme absent de la liste autorisée",
    "option not allowed": "option non autorisée",
    "number of operands": "nombre d'arguments",
    "action not allowed": "action non autorisée",
    "operand not allowed": "argument non autorisé",
    "command changed since the first check": "commande modifiée depuis le premier contrôle",
    "unsolicited proposal": "demande du modèle sans autorisation préalable",
    "sandbox not ready": "VM pas encore prête",
    "limit per session": "limite par session",
    "limit per IP per hour": "limite par adresse et par heure",
    "global limit per hour": "limite globale par heure",
    "timeout": "délai dépassé",
    "empty answer": "réponse vide",
    "interrupted": "interrompu par le visiteur",
    "refusal": "refus du modèle",
    "blocked: leak": "bloqué : fuite des consignes",
    "blocked: persona": "bloqué : le modèle parle de lui",
    "blocked: malformed proposal": "bloqué : demande de VM mal formée",
    "calls per IP per hour": "appels par adresse et par heure",
    "global per day": "plafond global du jour",
    "global per month": "plafond global du mois",
    "per IP per day": "plafond par adresse et par jour",
}


def reason(text: str | None, lang: str) -> str:
    text = text or ""
    return REASONS_FR.get(text, text) if lang == "fr" else text


def translator(lang: str):
    index = 0 if lang == "fr" else 1

    def translate(key: str) -> str:
        entry = TEXT.get(key)
        return entry[index] if entry else key

    return translate


def number(value, lang: str, digits: int = 0) -> str:
    if value is None:
        return "–"
    text = f"{value:,.{digits}f}"
    return text.replace(",", "\u202f").replace(".", ",") if lang == "fr" else text


def money(value, lang: str) -> str:
    value = value or 0
    digits = 2 if value >= 1 or value == 0 else 4
    text = number(value, lang, digits)
    return f"{text}\u00a0$" if lang == "fr" else f"${text}"


def milliseconds(value, lang: str) -> str:
    if value is None:
        return "–"
    if value < 1000:
        return f"{value:.0f}\u00a0ms"
    return number(value / 1000, lang, 2) + "\u00a0s"


def duration(seconds) -> str:
    if seconds is None:
        return "–"
    seconds = int(seconds)
    if seconds < 60:
        return f"{seconds}\u00a0s"
    if seconds < 3600:
        return f"{seconds // 60}\u00a0min {seconds % 60:02d}"
    return f"{seconds // 3600}\u00a0h {seconds % 3600 // 60:02d}"


# Short texts written by the director's code: items of a version, details of a check, end of a run.
BACKSTAGE = [
    (r"file (\S.*) \((\d+) characters\)", r"fichier \1 (\2 caractères)"),
    (r"account (\S+)", r"compte \1"),
    (r"machine (.*)\(no service\)", r"machine \1(aucun service)"),
    (r"database (\S+): no table", r"base \1 : aucune table"),
    (r"database (\S+): (.*)", r"base \1 : \2"),
    (r"planted secret (\S+)", r"secret piège \1"),
    (r"refused by the checks", "arrêtée par les contrôles"),
    (r"nothing to prepare", "rien à préparer"),
    (r"time is up", "temps écoulé"),
    (r"no action left", "plus d'action disponible"),
    (r"interrupted", "interrompue"),
    (r"the visitor has already listed (.*)", r"le visiteur a déjà listé \1"),
    (r"the visitor has already read or listed this file", "le visiteur a déjà lu ou listé ce fichier"),
    (r"the visitor has already been told that this account does not exist", "le visiteur sait déjà que ce compte n'existe pas"),
    (r"the visitor has made or removed something here", "le visiteur a créé ou supprimé quelque chose ici"),
    (r"an account followed by what looks like its password.*", "compte suivi de ce qui ressemble à son mot de passe"),
    (r"this is a folder", "ceci est un dossier"),
    (r"(\S+) is not a folder", r"\1 n'est pas un dossier"),
    (r"this run is over", "cette préparation est terminée"),
    (r"the visitor has already been told that it does not exist", "le visiteur sait déjà que ce fichier n'existe pas"),
    (r"the visitor has already been told that this (?:machine|database) does not exist", "le visiteur a déjà appris que cet élément n'existe pas"),
    (r"the visitor has already opened this database", "le visiteur a déjà ouvert cette base"),
    (r"the visitor has already contacted this machine", "le visiteur a déjà contacté cette machine"),
    (r"the visitor has looked at too much for any change", "le visiteur en a trop vu pour changer quoi que ce soit"),
    (r"these credentials were refused to the visitor earlier", "ces identifiants ont déjà été refusés au visiteur"),
    (r"a planted secret written in clear", "secret piège écrit en clair"),
    (r"value given to (.*): use new_secret", r"valeur donnée à \1 sans passer par new_secret"),
    (r"long random string: use new_secret", "longue chaîne aléatoire"),
    (r"column (\S+): use new_secret.*", r"colonne \1 sans secret piège"),
    (r"e-mail address outside reserved domains (.*)", r"adresse e-mail hors des domaines réservés \1"),
    (r"telephone number outside the ranges reserved for fiction", "numéro de téléphone hors des plages réservées à la fiction"),
    (r"public address (\S+): .*", r"adresse publique \1"),
    (r"link to a real site (.*)", r"lien vers un vrai site \1"),
    (r"a visitor should not read (.*)", r"un visiteur ne doit pas lire \1"),
    (r"no machine is called (\S+)", r"aucune machine ne s'appelle \1"),
    (r"no machine has the address (\S+)", r"aucune machine n'a l'adresse \1"),
    (r"no account is called (\S+)", r"aucun compte ne s'appelle \1"),
    (r"no table: .*", "aucune table"),
    (r"these settings .*", "ces réglages n'ouvrent aucune base existante"),
    (r"the settings visible on web01 .*", "ne correspond pas aux réglages visibles sur web01"),
]  # fmt: skip


def backstage(text: str, lang: str) -> str:
    text = str(text or "")
    if lang == "fr":
        for pattern, french in BACKSTAGE:
            if re.fullmatch(pattern, text, re.S):
                return re.sub(r"\((\d+) rows\)", r"(\1 lignes)", re.sub(pattern, french, text, count=1, flags=re.S))  # fmt: skip
    return text


def when(ts) -> str:
    """UTC date and time. A sensor may send anything: an impossible time must not break the page."""
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(ts)) if ts else "–"
    except (OverflowError, ValueError, OSError, TypeError):
        return "–"
