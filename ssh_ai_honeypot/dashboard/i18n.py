"""Interface text in French and English. Both columns are mandatory (checked by a test)."""

from __future__ import annotations

TEXT = {
    # navigation
    "app": ("Registre du leurre", "Decoy logbook"),
    "nav.overview": ("Vue d'ensemble", "Overview"),
    "nav.sessions": ("Sessions", "Sessions"),
    "nav.credentials": ("Identifiants", "Credentials"),
    "nav.answers": ("Réponses IA", "AI answers"),
    "nav.sandbox": ("Passages en VM", "VM pass-through"),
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
