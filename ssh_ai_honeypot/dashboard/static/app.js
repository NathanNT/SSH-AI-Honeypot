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
function every(delay, url, draw) {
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
  setTimeout(turn, delay);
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
  const item = node("li", { class: "card" }), head = node("div", { class: "card-head" }), who = node("div"), foot = node("div", { class: "card-foot" });
  who.append(node("a", { href: "/sessions/" + encodeURIComponent(row.id) }, row.intent), node("p", { class: "dim" }, [row.actor, row.ip, row.place].filter(Boolean).join(", ")));
  head.append(who, node("span", {}, row.duration));
  foot.append(drawRhythm(row.rhythm, row.level), drawSeverity(row.severity, row.level));
  item.append(head, drawScreen(row.screen), foot);
  return item;
}

const bottom = () => { for (const pre of document.querySelectorAll(".screen.small")) pre.scrollTop = pre.scrollHeight; };

function watching(section) {
  const cards = $("[data-live-cards]", section), others = $("[data-live-others]", section), who = $("[data-live-who]");
  bottom();
  document.fonts?.ready.then(bottom);
  every(4000, "/api/live", (data) => {
    if (who.textContent !== data.who) who.textContent = data.who;  // read aloud only when it changes
    section.hidden = !data.rows.length;
    const at = cards.contains(document.activeElement) ? document.activeElement.getAttribute("href") : null;
    cards.replaceChildren(...data.rows.map(drawCard));
    if (at) $(`a[href="${CSS.escape(at)}"]`, cards)?.focus();
    others.hidden = !data.others.length;
    others.replaceChildren(others.firstElementChild, ...data.others.flatMap((row) => [" ", node("a", { href: "/sessions/" + encodeURIComponent(row.id) }, row.ip)]), " ", others.lastElementChild);
    bottom();
  });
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
  const story = $("#story");
  let frames = [], last = 0, time = 0, playing = false, live = false, previous = 0, drawn = -1, shown = null, screen = new Screen();
  const total = () => (frames.length ? frames[frames.length - 1][0] : 0);
  const label = (s) => `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, "0")}`;

  function add(list) {  // pauses longer than two seconds are shortened, reading a session is not waiting for it
    for (const [t, text] of list) {
      const before = frames.length ? frames[frames.length - 1] : null;
      frames.push([before ? before[0] + Math.min(2, Math.max(0, t - before[2])) : 0, text, t]);
    }
  }
  const played = (real) => {  // real seconds since the arrival -> moment of the replay
    let found = 0;
    for (const f of frames) { if (f[2] > real) break; found = f[0]; }
    return found;
  };
  function mark() {  // which chapter is on screen
    if (!story) return;
    let current = null;
    for (const item of story.children) if (played(Number(item.dataset.at)) <= time) current = item;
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
    clock.textContent = `${label(time)} / ${label(total())}`;
    mark();
  }
  function state(on) { playing = on; button.textContent = on ? root.dataset.pause : root.dataset.play; }
  function tick(now) {
    if (!playing) return;
    time = Math.min(total(), time + ((now - previous) / 1000) * Number(speed.value));
    previous = now;
    render();
    if (time >= total()) state(false); else requestAnimationFrame(tick);
  }
  button.addEventListener("click", () => {
    if (playing) return state(false);
    if (time >= total()) time = 0;
    state(true);
    previous = performance.now();
    requestAnimationFrame(tick);
  });
  slider.addEventListener("input", () => { state(false); time = (slider.value / 1000) * total(); render(); });
  story?.addEventListener("click", (event) => {
    const line = event.target.closest("[data-until]");
    if (!line) return;
    state(false);
    time = played(Number(line.dataset.until) - 0.001);  // the command and its answer, not the next one
    render();
    root.scrollIntoView({ block: "nearest" });
  });
  root.addEventListener("told", () => { strokes(); mark(); });
  async function refresh() {
    const data = await load(`${url}?after=${last}`), atEnd = time >= total();
    last = data.last; live = data.live; add(data.frames);
    if (atEnd && !playing) time = total();
    render();
    strokes();
  }
  refresh().catch(() => { offline.hidden = false; }).finally(() => {
    if (live) setTimeout(function again() { refresh().catch(() => {}).finally(() => { if (live) setTimeout(again, 2000); }); }, 2000);
  });
}

function drawChapter(c) {
  const item = node("li", { "data-at": c.at }), body = node("div");
  body.append(node("h3", {}, c.title));
  if (c.note) {
    const note = node("p", { class: "dim" });
    note.append(c.link ? node("a", { href: c.link }, c.note) : c.note);
    body.append(note);
  }
  for (const x of c.lines) body.append(node("button", { class: "line typed", type: "button", "data-at": x.at, "data-until": x.until }, x.text));
  item.append(node("span", { class: "at" }, c.clock), body);
  return item;
}

function following(story) {  // a session in progress: chapters are added as they happen
  const time = $("[data-live-duration]"), state = $("[data-live-state]");
  let known = "";
  every(4000, `/api/sessions/${story.dataset.live}/story`, (data) => {
    time.textContent = data.duration;
    if (state) state.hidden = !data.live;
    const fresh = JSON.stringify(data.chapters);
    if (known !== fresh && !story.contains(document.activeElement)) {
      known = fresh;
      story.replaceChildren(...data.chapters.map(drawChapter));
      $("#player")?.dispatchEvent(new Event("told"));
    }
    return data.live;
  });
}

document.addEventListener("submit", (event) => {
  const question = event.target.dataset.confirm;
  if (question && !confirm(question)) event.preventDefault();
});
if ($("#live")) watching($("#live"));
if ($("#player")) player($("#player"));
if ($("#story")?.dataset.live) following($("#story"));
