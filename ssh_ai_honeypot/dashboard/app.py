"""The dashboard application. Run it in its own process, next to the database."""

from __future__ import annotations

import re
import secrets
import threading
import time
from pathlib import Path
from urllib.parse import urlencode, urlsplit

from jinja2 import Environment, FileSystemLoader, select_autoescape
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from .. import exports
from ..actors import classify
from ..analysis import TECHNIQUES, analyse, as_json, as_markdown
from ..campaigns import campaigns
from ..config import ConfigError, Settings
from ..director.ledger import Ledger
from ..experiment import compare
from ..journeys import journeys
from ..sanitize import defang, replay_text, visible
from ..store import Store
from . import data, i18n, story
from .auth import COOKIE, SESSION_SECONDS, Sessions, check_password, hash_password

HERE = Path(__file__).parent
THEMES = ("auto", "dark", "light")
LIVE_CARDS = 4  # visitors shown with their screen on the home page
FOUND = 6  # visits worth a look on the home page
LOOPBACK = {"127.0.0.1", "localhost", "::1"}
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    # Not "no-referrer": browsers would then send "Origin: null" with our own forms.
    "Referrer-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cache-Control": "no-store",
}


def part_of(path: str) -> str:
    """The entry of the main menu that a page belongs to."""
    parts = {"visits": ("/sessions", "/journeys", "/campaigns", "/files"), "trends": ("/trends", "/credentials", "/experiment"), "decoy": ("/decoy", "/answers", "/sandbox", "/director", "/data")}  # fmt: skip
    return next((name for name, starts in parts.items() if path.startswith(starts)), "watch" if path == "/" else "")  # fmt: skip


def host_name(value: str) -> str:
    try:
        return (urlsplit("//" + value).hostname or "").lower()
    except ValueError:
        return ""


class Shield:
    """Outermost layer: host allowlist, authentication, CSRF, response headers."""

    def __init__(self, app, dashboard: Dashboard):
        self.app, self.dash = app, dashboard

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            if scope["type"] == "lifespan":
                await self.app(scope, receive, send)
            return

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                names = {k.lower() for k, _ in message["headers"]}
                message["headers"] += [
                    (k.lower().encode(), v.encode())
                    for k, v in HEADERS.items()
                    if k.lower().encode() not in names
                ]
            await send(message)

        request = Request(scope, receive)
        response = self.refuse(request)
        await (response or self.app)(scope, receive, send_with_headers)

    def refuse(self, request: Request) -> Response | None:
        dash, path = self.dash, request.url.path
        # A page elsewhere could point its own name at 127.0.0.1 (DNS rebinding).
        if host_name(request.headers.get("host", "")) not in dash.hosts:
            return PlainTextResponse("unknown host", 421)
        if request.method not in ("GET", "HEAD", "POST"):
            return PlainTextResponse("method not allowed", 405)
        if request.method == "POST":
            origin = request.headers.get("origin")
            site = request.headers.get("sec-fetch-site", "same-origin")
            if site not in ("same-origin", "none"):
                return PlainTextResponse("cross-origin request refused", 403)
            if origin is not None and urlsplit(origin).netloc != request.headers.get("host"):
                return PlainTextResponse("cross-origin request refused", 403)
            if int(request.headers.get("content-length") or 0) > 20000:
                return PlainTextResponse("too large", 413)
        login = dash.sessions.find(request.cookies.get(COOKIE, ""))
        request.scope["login"] = login
        if login or path == "/login" or path.startswith("/static/"):
            return None
        if path.startswith("/api/"):
            return JSONResponse({"error": "authentication required"}, 401)
        return RedirectResponse("/login", 303)


class Dashboard:
    def __init__(self, settings: Settings, store: Store, password: str | None = None):
        self.settings, self.store, self.sessions = settings, store, Sessions()
        self.generated = ""
        self.hash = settings.dash_password_hash
        if password:
            self.hash = hash_password(password)
        elif not self.hash:
            self.generated = secrets.token_urlsafe(12)
            self.hash = hash_password(self.generated)
        extra = {host_name(h.strip()) for h in settings.dash_allowed_hosts.split(",") if h.strip()}
        self.hosts = LOOPBACK | {settings.dash_host.lower()} | extra
        self.hosts -= {"0.0.0.0", "::"}  # noqa: S104 - listening there is not a host name
        self.env = Environment(
            loader=FileSystemLoader(HERE / "templates"),
            autoescape=select_autoescape(default=True, default_for_string=True),
            trim_blocks=True,
            lstrip_blocks=True,
        )
        self.env.filters.update(
            visible=visible,
            defang=defang,
            when=i18n.when,
            duration=i18n.duration,
            clock=i18n.clock,
            sentence=lambda text: text[:1].upper() + text[1:],
        )
        self.env.globals.update(story_note=story_note, bound_by=bound_by)
        self.land = (HERE / "world.txt").read_text(encoding="utf-8").split("\n")
        routes = [
            Route("/", self.overview),
            Route("/login", self.login_page, methods=["GET"]),
            Route("/login", self.login, methods=["POST"]),
            Route("/logout", self.logout, methods=["POST"]),
            Route("/sessions", self.session_list),
            Route("/sessions/{sid}", self.session_page),
            Route("/sessions/{sid}/report.json", self.report_json),
            Route("/sessions/{sid}/report.md", self.report_markdown),
            Route("/sessions/{sid}/delete", self.delete_session, methods=["POST"]),
            Route("/journeys", self.journeys),
            Route("/campaigns", self.campaigns),
            Route("/campaigns/{cid}", self.campaign),
            Route("/campaigns/{cid}/{kind}", self.campaign_export),
            Route("/files", self.files),
            Route("/trends", self.trends),
            Route("/decoy", self.decoy),
            Route("/experiment", self.experiment),
            Route("/credentials", self.credentials),
            Route("/answers", self.answers),
            Route("/sandbox", self.sandbox),
            Route("/director", self.director),
            Route("/director/{run}", self.director_run),
            Route("/director/{run}/withdraw", self.withdraw, methods=["POST"]),
            Route("/data", self.data_page, methods=["GET"]),
            Route("/data", self.data_action, methods=["POST"]),
            Route("/language", self.language, methods=["POST"]),
            Route("/api/live", self.api_live),
            Route("/api/sessions/{sid}/story", self.api_story),
            Route("/api/sessions/{sid}/frames", self.api_frames),
            Mount("/static", StaticFiles(directory=HERE / "static")),
        ]
        handlers = {404: self.not_found}
        self.app = Shield(Starlette(routes=routes, exception_handlers=handlers), self)

        self.grouping = threading.Lock()
        self.known: tuple[float, list[dict]] = (0.0, [])
        self.watching = threading.Lock()
        self.watched: tuple[float, dict] = (0.0, {})
        self.memory: dict[str, tuple[float, dict]] = {}

    # --- helpers
    def all_campaigns(self) -> list[dict]:
        """Grouping reads every session: one calculation at a time, kept for a minute."""
        with self.grouping:
            made, found = self.known
            if time.monotonic() - made > 60 or not made:
                found = campaigns(self.store)
                self.known = (time.monotonic(), found)
            return found

    def known_campaigns(self) -> list[dict]:
        """What was found last. A newer answer is worked out apart; only the very first is awaited, a little."""
        made, _ = self.known
        if not made or (time.monotonic() - made > 60 and not self.grouping.locked()):
            worker = threading.Thread(target=self.all_campaigns, daemon=True)
            worker.start()
            if not made:
                worker.join(3)
        return self.known[1]

    def watch(self, fresh: bool = False) -> dict:
        """The last day, read session by session: kept for a few seconds."""
        with self.watching:
            made, found = self.watched
            if fresh or not made or time.monotonic() - made > 15:
                groups = {s["id"]: c["id"] for c in self.known_campaigns() for s in c["sessions"]}
                found = data.watch(self.store, groups, self.memory)
                found["grouped"] = bool(self.known[0])
                self.watched = (time.monotonic(), found)
            return found

    def theme(self, request: Request) -> str:
        choice = request.cookies.get("theme", "")
        return choice if choice in THEMES else "auto"

    def lang(self, request: Request) -> str:
        choice = request.cookies.get("lang", "")
        return choice if choice in ("fr", "en") else self.settings.dash_lang

    def page(self, request: Request, name: str, status: int = 200, **values) -> Response:
        lang, login = self.lang(request), request.scope.get("login")
        t = i18n.translator(lang)
        html = self.env.get_template(name).render(
            t=t,
            lang=lang,
            path=request.url.path,
            here=request.url.path + (f"?{request.url.query}" if request.url.query else ""),
            part=part_of(request.url.path),
            theme=self.theme(request),
            health=data.health(self.store, self.settings) if login else [],
            csrf=login.csrf if login else "",
            user=login.user if login else "",
            settings=self.settings,
            num=lambda v, d=0: i18n.number(v, lang, d),
            money=lambda v: i18n.money(v, lang),
            ms=lambda v: i18n.milliseconds(v, lang),
            bytes=lambda v: i18n.size(v, lang),
            has_demo=bool(
                login and self.store.one("SELECT 1 AS x FROM sessions WHERE demo=1 LIMIT 1")
            ),  # fmt: skip
            why=lambda v: i18n.reason(v, lang),
            tell=lambda v: i18n.backstage(v, lang),
            now=time.time(),
            **values,
        )
        return Response(html, status, media_type="text/html")

    async def form(self, request: Request) -> dict | None:
        """Form fields, or None if the CSRF token is missing or wrong."""
        form = await request.form(max_files=0, max_fields=10)
        login = request.scope.get("login")
        given = str(form.get("csrf", ""))
        if login is None or not secrets.compare_digest(given.encode(), login.csrf.encode()):
            return None
        return {k: str(v) for k, v in form.items()}

    def forbidden(self, request: Request) -> Response:
        t = i18n.translator(self.lang(request))
        return self.page(request, "message.html", 403, message=t("error.403"))

    async def not_found(self, request: Request, exc=None) -> Response:
        t = i18n.translator(self.lang(request))
        return self.page(request, "message.html", 404, message=t("error.404"))

    # --- access
    async def login_page(self, request: Request) -> Response:
        if request.scope.get("login"):
            return RedirectResponse("/", 303)
        return self.page(request, "login.html", error="")

    async def login(self, request: Request) -> Response:
        t = i18n.translator(self.lang(request))
        address = request.client.host if request.client else ""
        # Counted before the check, or a burst of simultaneous guesses would all be tried.
        if not self.sessions.attempt(address):
            return self.page(request, "login.html", 429, error=t("login.wait"))
        form = await request.form(max_files=0, max_fields=5)
        good_user = secrets.compare_digest(
            str(form.get("user", "")).encode(), self.settings.dash_user.encode()
        )
        password = str(form.get("password", ""))[:512]
        good = await run_in_threadpool(check_password, password, self.hash)
        if not (good and good_user):
            return self.page(request, "login.html", 401, error=t("login.error"))
        self.sessions.forgive(address)
        response = RedirectResponse("/", 303)
        response.set_cookie(
            COOKIE,
            self.sessions.create(self.settings.dash_user),
            max_age=SESSION_SECONDS,
            httponly=True,
            samesite="strict",
            secure=self.settings.dash_secure_cookie,
        )
        return response

    async def logout(self, request: Request) -> Response:
        if await self.form(request) is None:
            return self.forbidden(request)
        self.sessions.remove(request.cookies.get(COOKIE, ""))
        response = RedirectResponse("/login", 303)
        response.delete_cookie(COOKIE)
        return response

    async def language(self, request: Request) -> Response:
        form = await self.form(request)
        if form is None:
            return self.forbidden(request)
        back = form.get("back", "/")
        if not back.startswith("/") or back.startswith("//") or "\\" in back:
            back = "/"
        response = RedirectResponse(back, 303)
        for name, choices in (("lang", ("fr", "en")), ("theme", THEMES)):
            if form.get(name) in choices:
                response.set_cookie(name, form[name], max_age=31536000, samesite="strict", httponly=True)  # fmt: skip
        return response

    # --- pages
    def live_view(self, request: Request) -> dict:
        """Who is inside, worst first. The first ones come with the end of their screen."""
        t = i18n.translator(self.lang(request))
        rows = sorted(data.live(self.store), key=lambda s: (-s["score"], -s["started"]))
        for n, s in enumerate(rows):
            s["screen"] = data.tail(self.store, s) if n < LIVE_CARDS else []
        count, door = data.inside(self.store)  # exact, even when the list below is cut
        waiting = "" if not door else t("watch.door.one") if door == 1 else t("watch.door.many", n=door)  # fmt: skip
        who = t("watch.nobody") if not count else t("watch.one") if count == 1 else t("watch.many", n=count)  # fmt: skip
        return {
            "who": who,
            "door": waiting,
            "cards": rows[:LIVE_CARDS],
            "others": rows[LIVE_CARDS:][:20],
        }

    def overview(self, request: Request) -> Response:
        if not self.store.one("SELECT 1 AS x FROM sessions LIMIT 1"):
            return self.page(request, "first.html")
        return self.page(request, "overview.html", live=self.live_view(request), watch=self.watch(), found=FOUND)  # fmt: skip

    def trends(self, request: Request) -> Response:
        places = data.places(self.store)
        return self.page(request, "trends.html", activity=data.activity(self.store), places=places, spots=spots(places), commands=data.top_commands(self.store), land=self.land)  # fmt: skip

    def decoy(self, request: Request) -> Response:
        return self.page(request, "decoy.html", figures=data.figures(self.store), sources=data.answer_sources(self.store), parts=data.parts(self.store), decoys=data.decoys(self.store))  # fmt: skip

    def session_list(self, request: Request) -> Response:
        search = request.query_params.get("q", "")[:200].strip()
        only = request.query_params.get("only", "")
        only = only if only in ("worth", "live", "shell") else ""
        raw = request.query_params.get("page", "0")
        page = int(raw) if raw.isascii() and raw.isdigit() and len(raw) < 6 else 0
        if only == "worth":
            return self.page(request, "worth.html", watch=self.watch(), only=only, search="", link=lambda _n, k: "/sessions?" + urlencode({"only": k} if k else {}))  # fmt: skip
        rows, more = data.sessions(self.store, search, only == "shell", page, live=only == "live")  # fmt: skip

        def link(number: int = 0, choice: str | None = None) -> str:
            query = {"q": search, "only": only if choice is None else choice, "page": number or ""}
            return "/sessions?" + urlencode({k: v for k, v in query.items() if v})

        return self.page(request, "sessions.html", rows=rows, more=more, page=page, search=search, only=only, link=link)  # fmt: skip

    def tell(self, sid: str, report: dict) -> list[dict]:
        lures = self.store.rows("SELECT ts, lure, action FROM lure_uses WHERE session_id=? ORDER BY id LIMIT 200", (sid,))  # fmt: skip
        return story.chapters(report, data.director_runs(self.store, sid), lures)

    def session_page(self, request: Request) -> Response:
        sid = request.path_params["sid"]
        report = analyse(self.store, sid)
        if report is None:
            t = i18n.translator(self.lang(request))
            return self.page(request, "message.html", 404, message=t("error.404"))
        s = report["session"]
        frames = self.store.one("SELECT COUNT(*) AS n FROM frames WHERE session_id=?", (sid,))["n"]
        entered = any(a["accepted"] for a in report["auth"]) or bool(report["commands"]) or bool(report["files"]) or s["protocol"] == "http"  # fmt: skip
        told = self.tell(sid, report)
        left = self.settings.retention_days - int((time.time() - s["started"]) // 86400)
        return self.page(request, "session.html", r=report, s=s, frames=frames, entered=entered, who=classify(self.store, sid), told=told, opening=story.opening(told), other=data.elsewhere(self.store, s), campaign=next((c for c in self.known_campaigns() if any(x["id"] == sid for x in c["sessions"])), None), left=max(0, left), decisions=data.decisions(self.store, sid), runs=data.director_runs(self.store, sid))  # fmt: skip

    def journeys(self, request: Request) -> Response:
        return self.page(request, "journeys.html", journeys=journeys(self.store)[:40])

    def campaigns(self, request: Request) -> Response:
        found = self.all_campaigns()
        now = time.time()
        start = min((c["first"] for c in found), default=now - 86400)
        span = max(now - start, 3600)
        for c in found[:15]:
            c["strokes"] = story.rhythm([s["started"] - start for s in c["sessions"]], span)
        return self.page(request, "campaigns.html", campaigns=found, start=start)

    def campaign(self, request: Request) -> Response:
        wanted = request.path_params["cid"]
        found = next((c for c in self.all_campaigns() if c["id"] == wanted), None)
        if found is None:
            t = i18n.translator(self.lang(request))
            return self.page(request, "message.html", 404, message=t("error.404"))
        rules = exports.sigma(found)
        return self.page(request, "campaign.html", c=found, techniques=TECHNIQUES, sigma=rules)

    def campaign_export(self, request: Request) -> Response:
        wanted, kind = request.path_params["cid"], request.path_params["kind"]
        found = next((c for c in self.all_campaigns() if c["id"] == wanted), None)
        lang = self.lang(request)
        if found is None:
            return PlainTextResponse("not found", 404)
        try:
            if kind == "stix.json":
                body, media = exports.stix(found), "application/stix+json;version=2.1"
            elif kind == "sigma.yml":
                body, media = exports.sigma(found), "application/yaml"
            elif kind == "report.md":
                body, media = exports.report(found, lang, i18n.translator(lang)), "text/markdown"
            else:
                return PlainTextResponse("not found", 404)
        except ConfigError as exc:
            return PlainTextResponse(str(exc), 501)
        return Response(body, media_type=media, headers={"Content-Disposition": f'attachment; filename="{found["id"]}-{kind}"'})  # fmt: skip

    def files(self, request: Request) -> Response:
        return self.page(request, "files.html", files=data.files(self.store))

    def experiment(self, request: Request) -> Response:
        return self.page(request, "experiment.html", x=compare(self.store))

    def credentials(self, request: Request) -> Response:
        return self.page(request, "credentials.html", c=data.credentials(self.store))

    def answers(self, request: Request) -> Response:
        return self.page(request, "answers.html", models=data.models(self.store), failures=data.failures(self.store), figures=data.figures(self.store))  # fmt: skip

    def sandbox(self, request: Request) -> Response:
        return self.page(request, "sandbox.html", decisions=data.decisions(self.store))

    def director(self, request: Request) -> Response:
        return self.page(request, "director.html", **data.director(self.store))

    def director_run(self, request: Request) -> Response:
        found = data.director_run(self.store, request.path_params["run"])
        if found is None:
            t = i18n.translator(self.lang(request))
            return self.page(request, "message.html", 404, message=t("error.404"))
        return self.page(request, "director_run.html", **found)

    async def withdraw(self, request: Request) -> Response:
        form = await self.form(request)
        if form is None:
            return self.forbidden(request)
        run, version = request.path_params["run"], str(form.get("version", ""))
        row = self.store.one("SELECT id FROM director_versions WHERE run_id=? AND id=?", (run, int(version))) if version.isascii() and version.isdigit() and len(version) < 12 else None  # fmt: skip
        if row:
            await run_in_threadpool(Ledger(self.store).withdraw, row["id"])
        return RedirectResponse(f"/director/{run}" if re.fullmatch(r"[0-9a-f]{1,32}", run) else "/director", 303)  # fmt: skip

    def data_page(self, request: Request) -> Response:
        old = self.store.one("SELECT COUNT(*) AS n FROM sessions WHERE started<?", (time.time() - self.settings.retention_days * 86400,))["n"]  # fmt: skip
        row = self.store.one("SELECT COUNT(*) AS n, MIN(started) AS oldest, COALESCE(SUM(demo),0) AS demo FROM sessions")  # fmt: skip
        done = request.query_params.get("done", "")
        sensors = self.store.rows("SELECT name,last_seen,received,rejected,enabled FROM sensors ORDER BY name")  # fmt: skip
        return self.page(request, "data.html", sensors=sensors, row=row, old=old, done=int(done) if done.isascii() and done.isdigit() and len(done) < 9 else None)  # fmt: skip

    async def data_action(self, request: Request) -> Response:
        form = await self.form(request)
        if form is None:
            return self.forbidden(request)
        action, count = form.get("action"), 0
        if action == "purge":
            count = await run_in_threadpool(self.store.purge)
        elif action == "demo":
            count = await run_in_threadpool(self.store.delete_demo)
        elif action == "ip" and form.get("ip", "").strip():
            count = await run_in_threadpool(self.store.delete_ip, form["ip"].strip())
        return RedirectResponse(f"/data?done={count}", 303)

    async def delete_session(self, request: Request) -> Response:
        if await self.form(request) is None:
            return self.forbidden(request)
        await run_in_threadpool(self.store.delete_session, request.path_params["sid"])
        return RedirectResponse("/sessions", 303)

    # --- exports and JSON
    def _export(self, request: Request, kind: str) -> Response:
        report = analyse(self.store, request.path_params["sid"])
        if report is None:
            return PlainTextResponse("not found", 404)
        lang = self.lang(request)
        if kind == "json":
            body, media = as_json(report), "application/json"
        else:
            body, media = as_markdown(report, lang, i18n.translator(lang)), "text/markdown"
        name = f"session-{report['session']['id']}.{kind}"
        return Response(body, media_type=media, headers={"Content-Disposition": f'attachment; filename="{name}"'})  # fmt: skip

    def report_json(self, request: Request) -> Response:
        return self._export(request, "json")

    def report_markdown(self, request: Request) -> Response:
        return self._export(request, "md")

    def api_live(self, request: Request) -> Response:
        t, live = i18n.translator(self.lang(request)), self.live_view(request)

        def brief(s: dict) -> dict:
            return {
                "id": s["id"],
                "ip": visible(s["ip"]),
                "place": visible(s["country"] or ""),
                "actor": t("actor." + s["actor"]),
                "intent": t("intent." + s["intent"]),
                "severity": s["severity"],
                "level": t("severity." + s["severity"]),
                "duration": i18n.duration(time.time() - s["started"]),
                "rhythm": s["rhythm"],
                "beats": f"{s['commands']} {t('col.commands').lower()}",
                "screen": [{k: visible(v) for k, v in x.items()} for x in s["screen"]],
            }

        return JSONResponse({"who": live["who"], "door": live["door"], "look": len(self.watch()["found"]), "rows": [brief(s) for s in live["cards"]], "others": [brief(s) for s in live["others"]]})  # fmt: skip

    def api_story(self, request: Request) -> Response:
        """The story of a session in progress, for the page to add what is new."""
        report = analyse(self.store, request.path_params["sid"])
        if report is None:
            return JSONResponse({"error": "not found"}, 404)
        t, s = i18n.translator(self.lang(request)), report["session"]
        return JSONResponse(
            {
                "live": s["ended"] is None,
                "duration": i18n.duration((s["ended"] or time.time()) - s["started"]),
                "chapters": [
                    {
                        "title": t("story." + c["key"]),
                        "at": c["at"],
                        "clock": i18n.clock(c["at"]),
                        "note": story_note(c, t),
                        "account": visible(c["user"] or "")[:60],
                        "link": f"/director/{c['link']}" if c["link"] else "",
                        "lines": [{**x, "text": visible(x["text"])} for x in c["lines"]],
                    }
                    for c in self.tell(s["id"], report)
                ],
            }
        )

    def api_frames(self, request: Request) -> Response:
        after = request.query_params.get("after", "0")
        after = int(after) if after.isascii() and after.isdigit() and len(after) < 16 else 0
        sid = request.path_params["sid"]
        rows = self.store.rows("SELECT id,t,data FROM frames WHERE session_id=? AND id>? ORDER BY id LIMIT 7000", (sid, after))  # fmt: skip
        session = self.store.one("SELECT ended FROM sessions WHERE id=?", (sid,))
        return JSONResponse(
            {
                "live": bool(session and session["ended"] is None),
                "last": rows[-1]["id"] if rows else after,
                "frames": [[round(r["t"], 3), replay_text(r["data"])] for r in rows],
            }
        )


def story_note(c: dict, t) -> str:
    """The small line under the title of a chapter."""
    n, out = c["count"], []
    if c["key"] == "arrival.in" and c["user"]:
        tries = t(f"story.tries.{n}") if n < 2 else t("story.tries.n", n=n)
        out.append(f"{tries}, {t('told.as')}")  # the page adds the name, as the visitor typed it
    elif c["key"] == "arrival.out" and n:
        out.append(t("story.refused.1") if n == 1 else t("story.refused.n", n=n))
    if c["more"]:
        out.append(t("story.more.1") if c["more"] == 1 else t("story.more", n=c["more"]))
    if c["files"]:
        out.append(t("story.files.1") if c["files"] == 1 else t("story.files", n=c["files"]))
    if c["baits"]:
        out.append(f"{t('story.bait')} {', '.join(t('lure.' + b) for b in c['baits'])}")
    if c["prepared"]:
        out.append(t("story.prepared"))
    if c["link"]:
        out.append(t("story.backstage.see"))
    return ". ".join(out)


def bound_by(c: dict) -> str:
    """What holds a campaign together, to tell it from another with the same intent."""
    if c["shared"] and c["shared"][0]["sessions"] > 1:
        return defang(c["shared"][0]["value"])[:120]
    return visible(story.telling([x["text"] for x in c["commands"]]))[:120]


def spots(places: list[dict]) -> list[dict]:
    """Where to write each count on the map of characters. Neighbours are added up, or they overlap."""
    out: list[dict] = []
    for p in places:
        x, y = (p["lon"] + 180) / 360 * 1040, (80 - p["lat"]) / 138 * 370
        near = next((q for q in out if abs(q["x"] - x) < 50 and abs(q["y"] - y) < 28), None)
        if near:
            near["n"] += p["n"]
        elif 0 <= x <= 1040 and 0 <= y <= 370:
            out.append({"x": round(x), "y": round(y), "n": p["n"]})
    return out


def check_exposure(settings: Settings) -> None:
    """Listening beyond localhost needs an explicit choice and a chosen password."""
    if settings.dash_host in LOOPBACK:
        return
    if not settings.dash_allow_remote:
        raise ConfigError(
            "the dashboard only listens on localhost unless HONEY_DASH_ALLOW_REMOTE=1"
        )
    if not settings.dash_password_hash:
        raise ConfigError("HONEY_DASH_PASSWORD_HASH is required when the dashboard is not on localhost")  # fmt: skip


def run(settings: Settings) -> None:
    import uvicorn

    check_exposure(settings)
    store = Store(settings)
    dashboard = Dashboard(settings, store)
    dashboard.known_campaigns()  # so that the first page does not have to wait
    print(f"Dashboard on http://{settings.dash_host}:{settings.dash_port}/ (user: {settings.dash_user})")  # fmt: skip
    if dashboard.generated:
        print(f"One-time password for this run: {dashboard.generated}", flush=True)
        print("Set HONEY_DASH_PASSWORD_HASH to choose one (ssh-ai-honeypot hash-password).")
    uvicorn.run(
        dashboard.app,
        host=settings.dash_host,
        port=settings.dash_port,
        log_level="warning",
        server_header=False,
        proxy_headers=False,
    )
