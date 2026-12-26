"use strict";
// Attacker data only ever reaches the page through textContent. No innerHTML in this file.
const SVG = "http://www.w3.org/2000/svg";
const $ = (selector, root = document) => root.querySelector(selector);

function node(tag, attributes = {}, text) {
  const svg = ["svg", "path"].includes(tag);
  const el = svg ? document.createElementNS(SVG, tag) : document.createElement(tag);
  for (const [key, value] of Object.entries(attributes)) el.setAttribute(key, value);
  if (text !== undefined) el.textContent = text;
  return el;
}

async function load(url) {
  const response = await fetch(url, { headers: { Accept: "application/json" } });
  if (response.status === 401) location.assign("/login");
  if (!response.ok) throw new Error(response.status);
  return response.json();
}

// Tabs scroll sideways on a phone: bring the current one into view.
for (const here of document.querySelectorAll(".tabs [aria-current], .choices [aria-current]")) {
  const bar = here.parentElement;
  if (here.offsetLeft + here.offsetWidth > bar.offsetLeft + bar.clientWidth) bar.scrollLeft = here.offsetLeft - bar.offsetLeft - 24;
}

// The page keeps what it shows when the dashboard stops answering, and says so.
const offline = $("#offline");
function every(delay, url, draw, first = delay) {
  let failed = 0;
  async function turn() {
    let again = true;
    if (!document.hidden) {
      try {
        again = draw(await load(url)) !== false;
        failed = 0;
      } catch { failed++; }
      if (offline) offline.hidden = failed < 2;
    }
    if (again) setTimeout(turn, delay * Math.min(5, 1 + failed));
  }
  setTimeout(turn, first);
}

function drawRhythm(path, label) {
  const svg = node("svg", { class: "rhythm", viewBox: "0 0 100 16", preserveAspectRatio: "none", role: "img", "aria-label": label });
  svg.append(node("path", { class: "base", d: "M0 8H100" }), node("path", { class: "beat", d: path }));
  return svg;
}

const SHAPES = { high: "M6 1l5.2 9.5H.8z", medium: "M6 .8L11.2 6 6 11.2.8 6z", low: "M2 6a4 4 0 1 0 8 0a4 4 0 1 0-8 0" };
function drawSeverity(key, text) {
  const span = node("span", { class: "sev sev-" + key }), svg = node("svg", { viewBox: "0 0 12 12", "aria-hidden": "true" });
  svg.append(node("path", { d: SHAPES[key] || SHAPES.low }));
  span.append(svg, text);
  return span;
}

function drawScreen(rows) {
  const pre = node("pre", { class: "screen small", "aria-hidden": "true" });
  for (const row of rows) {
    pre.append(node("span", { class: "ask" }, "$ "), node("span", { class: "typed" }, row.line), "\n");
    if (row.output) pre.append(row.output + "\n");
  }
  pre.append(node("span", { class: "ask" }, "$ "), node("span", { class: "caret" }));
  return pre;
}

function drawCard(row) {
  const about = node("p", { class: "dim" });
  about.append(row.actor + ", ", node("code", {}, row.ip), row.place ? ", " + row.place : "");
  const item = node("li", { class: "card", "data-id": row.id }), head = node("div", { class: "card-head" }), who = node("div"), foot = node("div", { class: "card-foot" });
  who.append(node("a", { href: "/sessions/" + encodeURIComponent(row.id) }, row.intent), about);
  head.append(who, node("span", {}, row.duration));
  foot.append(drawRhythm(row.rhythm, row.beats), drawSeverity(row.severity, row.level));
  item.append(head, drawScreen(row.screen), foot);
  return item;
}

const bottom = () => { for (const pre of document.querySelectorAll(".screen.small")) pre.scrollTop = pre.scrollHeight; };

// Puts `made` in place of what is there, item by item: what did not change is not touched, so that a
// focus or a selection survives. `known` maps a key to the JSON it was drawn from.
function patch(list, rows, known, key, draw, light) {
  const old = new Map([...list.children].map((el) => [el.dataset.id, el]));
  let next = list.firstElementChild;
  for (const row of rows) {
    const id = key(row), text = JSON.stringify(light ? light(row) : row);
    let el = old.get(id);
    old.delete(id);
    if (!el || known.get(id) !== text) {
      if (el && el.contains(document.activeElement)) { const href = document.activeElement.getAttribute("href"), made = draw(row); el.replaceWith(made); if (next === el) next = made; el = made; if (href) $(`a[href="${CSS.escape(href)}"]`, el)?.focus(); }
      else { const made = draw(row); if (el) { if (next === el) next = made; el.replaceWith(made); } el = made; }
      known.set(id, text);
    }
    if (el === next) next = next.nextElementSibling; else list.insertBefore(el, next);
  }
  for (const [id, el] of old) { el.remove(); known.delete(id); }
}

function watching(section) {
  const cards = $("[data-live-cards]", section), others = $("[data-live-others]", section), who = $("[data-live-who]");
  const door = $("[data-live-door]"), changed = $("[data-changed]"), known = new Map();
  let around = "";
  bottom();
  document.fonts?.ready.then(bottom);
  every(4000, "/api/live", (data) => {
    if (who.textContent !== data.who) who.textContent = data.who;  // read aloud only when it changes
    door.textContent = data.door;
    door.hidden = !data.door;
    changed.hidden = data.look === Number(section.dataset.look);
    section.hidden = !data.rows.length;
    patch(cards, data.rows, known, (row) => row.id, drawCard, ({ duration, ...rest }) => rest);
    for (const row of data.rows) $(`[data-id="${CSS.escape(row.id)}"] .card-head > span`, cards).textContent = row.duration;
    others.hidden = !data.others.length;
    const list = JSON.stringify(data.others.map((row) => row.id));
    if (around !== list && !others.contains(document.activeElement)) {
      around = list;
      others.replaceChildren(others.firstElementChild, ...data.others.flatMap((row) => {
        const link = node("a", { href: "/sessions/" + encodeURIComponent(row.id) });
        link.append(node("code", {}, row.ip));
        return [" ", link];
      }), " ", others.lastElementChild);
    }
    bottom();
  }, 0);  // at once: what the server drew is replaced before anybody has a hand on it
}

// A deliberately small terminal: newline, carriage return, backspace, tab, clear.
class Screen {
  constructor() { this.clear(); }
  clear() { this.lines = [[]]; this.column = 0; }
  write(text) {
    for (const ch of text) {
      const line = this.lines[this.lines.length - 1];
      if (ch === "\n") { this.lines.push([]); this.column = 0; if (this.lines.length > 4000) this.lines.shift(); }
      else if (ch === "\r") this.column = 0;
      else if (ch === "\b") this.column = Math.max(0, this.column - 1);
      else if (ch === "\f") this.clear();
      else { while (line.length < this.column) line.push(" "); line[this.column++] = ch; }
    }
  }
  toString() { return this.lines.map((line) => line.join("").trimEnd()).join("\n"); }
}

// After a prompt comes what the visitor typed: the only text in amber.
function inked(text) {
  const out = [];
  let plain = "";
  for (const line of text.split("\n")) {
    const found = /^([\w.-]{1,40}@[\w.-]{1,60}:[^#$]{0,200}[#$] )(.+)$/.exec(line);
    if (found) {
      out.push(plain, node("span", { class: "ask" }, found[1]), node("span", { class: "typed" }, found[2]));
      plain = "\n";
    } else plain += line + "\n";
  }
  return [...out, plain.slice(0, -1)];
}

function player(root) {
  const pre = $("pre", root), button = $("[data-toggle]", root), slider = $("input", root), beat = $(".beat", root);
  const clock = $(".clock", root), speed = $("[data-speed]", root), url = `/api/sessions/${root.dataset.session}/frames`;
  const story = $("#story"), following = $("[data-following]"), back = $("[data-back]", root), home = $("[data-return]", root), start = $("[data-start]", root);
  let pinned = null, chosen = null;
  let frames = [], last = 0, time = 0, playing = false, live = false, previous = 0, drawn = -1, shown = null, screen = new Screen();
  const total = () => (frames.length ? frames[frames.length - 1][0] : 0);
  const label = (s) => `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, "0")}`;

  function add(list) {  // pauses longer than two seconds are shortened, reading a session is not waiting for it
    for (const [t, text] of list) {
      const before = frames.length ? frames[frames.length - 1] : null;
      frames.push([before ? before[0] + Math.min(2, Math.max(0, t - before[2])) : 0, text, t]);
    }
  }
  function run() {
    opened?.remove();
    state(true);
    button.hidden = false;
    previous = performance.now();
    requestAnimationFrame(tick);
  }
  const played = (real) => {  // real seconds since the arrival -> moment of the replay
    let found = 0;
    for (const f of frames) { if (f[2] > real) break; found = f[0]; }
    return found;
  };
  // When the answer to a command is on screen: the first prompt that comes back after it, before the next one is typed.
  function answered(at, until) {
    let text = "", found = null;
    for (const f of frames) {
      if (f[2] < at - 0.001) continue;
      if (f[2] >= until) break;
      text = (text + f[1]).slice(-400);
      found = f[0];
      if (/\n[^\n]{0,300}[#$] $/.test(text)) break;
    }
    return found ?? played(until);
  }
  const opened = $("[data-opened]");
  function choose(line, first) {
    if (!first) opened?.remove();
    chosen?.removeAttribute("aria-pressed");
    chosen = line;
    chosen.setAttribute("aria-pressed", "true");
    pinned = line.closest("li");
    time = answered(Number(line.dataset.at), Number(line.dataset.until));
    render();
  }
  function mark() {  // which chapter is on screen
    if (!story) return;
    let current = pinned;
    if (!current) for (const item of story.children) if (played(Number(item.dataset.at)) <= time) current = item;
    for (const item of story.children) item === current ? item.setAttribute("aria-current", "step") : item.removeAttribute("aria-current");
  }
  function strokes() {
    const end = total() || 1, spots = new Set();
    if (story) for (const line of story.querySelectorAll("[data-until]")) spots.add(Math.min(99.5, Math.max(0.5, (played(Number(line.dataset.at)) / end) * 100)).toFixed(1));
    beat.setAttribute("d", [...spots].map((x) => `M${x} 2V14`).join(""));
  }
  function render() {
    let count = frames.findIndex((f) => f[0] > time);
    if (count < 0) count = frames.length;
    if (count < drawn || drawn < 0) { screen = new Screen(); drawn = 0; }
    for (; drawn < count; drawn++) screen.write(frames[drawn][1]);
    const text = screen.toString();
    if (shown !== text) { shown = text; pre.replaceChildren(...inked(text)); pre.scrollTop = pre.scrollHeight; }
    slider.value = total() ? (time / total()) * 1000 : 1000;
    slider.setAttribute("aria-valuetext", `${label(time)} / ${label(total())}`);
    clock.textContent = `${label(time)} / ${label(total())}`;
    const late = live && time < total();
    back.hidden = !late;
    button.hidden = !playing && time >= total();  // nothing left to go on with
    if (following) following.hidden = !live || late;
    mark();
  }
  function state(on) { playing = on; if (on) { pinned = null; chosen?.removeAttribute("aria-pressed"); } button.textContent = on ? root.dataset.pause : root.dataset.play; }
  function tick(now) {
    if (!playing) return;
    time = Math.min(total(), time + ((now - previous) / 1000) * Number(speed.value));
    previous = now;
    render();
    if (time >= total()) { state(false); if (document.activeElement === button) start.focus({ preventScroll: true }); button.hidden = true; } else requestAnimationFrame(tick);
  }
  button.addEventListener("click", () => {
    if (playing) return state(false);
    run();
  });
  start.addEventListener("click", () => { state(false); time = 0; run(); });
  back.addEventListener("click", () => { state(false); pinned = null; time = total(); render(); button.focus(); });
  home.addEventListener("click", () => { chosen?.scrollIntoView({ block: "center" }); chosen?.focus({ preventScroll: true }); });
  slider.addEventListener("input", () => { opened?.remove(); state(false); pinned = null; chosen?.removeAttribute("aria-pressed"); time = (slider.value / 1000) * total(); render(); });
  story?.addEventListener("click", (event) => {
    const line = event.target.closest("[data-until]");
    if (!line) return;
    state(false);
    choose(line);
    home.hidden = false;
    root.scrollIntoView({ block: "nearest" });
  });
  root.addEventListener("told", () => { strokes(); mark(); });
  async function refresh() {
    const data = await load(`${url}?after=${last}`), atEnd = time >= total();
    last = data.last; live = data.live; add(data.frames);
    if (atEnd && !playing && !pinned) time = total();
    render();
    strokes();
  }
  refresh().then(() => { const best = story?.querySelector("[data-open]"); if (best) choose(best, true); }).catch(() => { offline.hidden = false; }).finally(() => {
    if (live) setTimeout(function again() { refresh().catch(() => {}).finally(() => { if (live) setTimeout(again, 2000); }); }, 2000);
  });
}

function drawLine(x) {
  if (x.file) return node("code", { class: "line typed" }, x.text);  // nothing to see on the screen
  return node("button", { class: "line typed", type: "button", "data-at": x.at, "data-until": x.until }, x.text);
}

function drawChapter(c) {
  const item = node("li", { "data-at": c.at, "data-id": c.id }), body = node("div");
  body.append(node("h3", {}, c.title));
  if (c.note) {
    const note = node("p", { class: "dim" });
    note.append(c.link ? node("a", { href: c.link }, c.note) : c.note);
    if (c.account) note.append(" ", node("code", { class: "typed" }, c.account));
    body.append(note);
  }
  body.append(...c.lines.map(drawLine));
  item.append(node("span", { class: "at" }, c.clock), body);
  return item;
}

function growing(story) {  // a session in progress: what is new is added, the rest is left alone
  const time = $("[data-live-duration]"), state = $("[data-live-state]"), known = new Map();
  [...story.children].forEach((el, i) => { el.dataset.id = String(i); });
  every(4000, `/api/sessions/${story.dataset.live}/story`, (data) => {
    time.textContent = data.duration;
    if (state) state.hidden = !data.live;
    const rows = data.chapters.map((c, i) => ({ ...c, id: String(i) }));
    for (const c of rows) {  // the chapter being read only gets its new lines
      const el = story.children[c.id];
      if (!el || !el.contains(document.activeElement)) continue;
      const have = el.querySelectorAll(".line");
      el.lastElementChild.append(...c.lines.slice(have.length).map(drawLine));
      c.lines.forEach((x, i) => { if (have[i]) have[i].dataset.until = x.until; });
      known.set(c.id, JSON.stringify(c));
    }
    patch(story, rows, known, (c) => c.id, drawChapter);
    $("#player")?.dispatchEvent(new Event("told"));
    return data.live;
  });
}

document.addEventListener("submit", (event) => {
  const question = event.target.dataset.confirm;
  if (question && !confirm(question)) event.preventDefault();
});
if ($("#live")) watching($("#live"));
if ($("#player")) player($("#player"));
if ($("#story")?.dataset.live) growing($("#story"));
