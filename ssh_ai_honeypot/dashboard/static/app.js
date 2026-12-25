"use strict";
// Attacker data only ever reaches the page through textContent. No innerHTML in this file.
const SVG = "http://www.w3.org/2000/svg";
const $ = (selector, root = document) => root.querySelector(selector);

function node(tag, attributes = {}, text) {
  const svg = ["svg", "rect", "line", "text", "circle", "g"].includes(tag);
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

// On a phone the menu scrolls sideways: bring the current page into view.
const here = $("nav a[aria-current]");
if (here) here.parentElement.scrollLeft = here.offsetLeft - here.parentElement.offsetLeft - 24;

function tooltip(host) {
  const tip = node("div", { class: "tip", hidden: "" });
  host.append(tip);
  return {
    show(target, text) {
      tip.textContent = text;
      tip.hidden = false;
      const box = host.getBoundingClientRect(), at = target.getBoundingClientRect();
      const x = at.left + at.width / 2 - box.left - tip.offsetWidth / 2;
      tip.style.left = Math.max(0, Math.min(x, box.width - tip.offsetWidth)) + "px";
      tip.style.top = at.top - box.top - tip.offsetHeight - 6 + "px";
    },
    hide() { tip.hidden = true; },
  };
}

function hover(el, tip, text) {
  el.addEventListener("pointerenter", () => tip.show(el, text));
  el.addEventListener("focus", () => tip.show(el, text));
  el.addEventListener("pointerleave", tip.hide);
  el.addEventListener("blur", tip.hide);
}

function drawActivity(host, rows) {
  const width = host.clientWidth || 520, height = 210, left = 34, bottom = 24, top = 10;
  const peak = Math.max(1, ...rows.map((r) => r.n));
  let step = 1;  // whole sessions only: 1, 2, 5, 10, 20...
  for (let i = 0; peak / step > 4; i++) step *= i % 3 === 1 ? 2.5 : 2;
  const max = Math.ceil(peak / step) * step, plot = height - bottom - top;
  const svg = node("svg", { viewBox: `0 0 ${width} ${height}`, role: "img", "aria-label": host.dataset.label });
  const tip = tooltip(host);
  for (let value = 0; value <= max; value += step) {
    const y = top + plot - (value / max) * plot;
    svg.append(node("line", { x1: left, x2: width, y1: y, y2: y }));
    svg.append(node("text", { x: left - 8, y: y + 4, "text-anchor": "end" }, value));
  }
  const slot = (width - left) / rows.length, thick = Math.min(24, slot - 2);
  rows.forEach((row, i) => {
    const x = left + i * slot, tall = (row.n / max) * plot;
    const hit = node("rect", { class: "hit", x, y: top, width: slot, height: plot, tabindex: row.n ? 0 : -1 });
    hover(hit, tip, `${row.hour} · ${row.n}`);
    svg.append(hit);
    if (row.n) svg.append(node("rect", { class: "bar", x: x + (slot - thick) / 2, y: top + plot - tall, width: thick, height: tall, rx: Math.min(3, tall / 2) }));
    if (i % (width < 440 ? 6 : 4) === 0) svg.append(node("text", { x: x + slot / 2, y: height - 6, "text-anchor": "middle" }, row.hour));
  });
  host.prepend(svg);
}

function drawPlaces(map, places) {
  const tip = tooltip(map.parentElement);
  const peak = Math.max(1, ...places.map((p) => p.n));
  for (const place of places) {
    const x = ((place.lon + 180) / 360) * 1000, y = ((80 - place.lat) / 138) * 420;
    const dot = node("circle", { cx: x.toFixed(1), cy: y.toFixed(1), r: (6 + 16 * Math.sqrt(place.n / peak)).toFixed(1), tabindex: 0 });
    hover(dot, tip, `${[place.city, place.country].filter(Boolean).join(", ")} · ${place.n}`);
    map.append(dot);
  }
}

function drawLive(data) {
  for (const [key, value] of Object.entries(data.figures)) {
    const el = $(`[data-figure="${key}"]`);
    if (el) el.textContent = value;
  }
  $("[data-live-empty]").hidden = data.rows.length > 0;
  $("[data-live-rows]").replaceChildren(...data.rows.map((row) => {
    const item = node("li"), link = node("a", { href: "/sessions/" + encodeURIComponent(row.id) });
    link.append(node("code", {}, row.ip));
    item.append(link, node("span", {}, row.user), node("code", { class: "evidence" }, row.last), node("span", { class: "dim" }, row.duration));
    return item;
  }));
}

function overview() {
  load("/api/overview").then((data) => {
    drawActivity($("#activity"), data.activity);
    drawPlaces($("#map"), data.places);
  });
  setInterval(() => { if (!document.hidden) load("/api/live").then(drawLive).catch(() => {}); }, 4000);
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

function player(root) {
  const pre = $("pre", root), button = $("[data-toggle]", root), slider = $("input", root);
  const clock = $(".clock", root), speed = $("[data-speed]", root), url = `/api/sessions/${root.dataset.session}/frames`;
  let frames = [], last = 0, time = 0, playing = false, live = false, previous = 0, drawn = -1, screen = new Screen();
  const total = () => (frames.length ? frames[frames.length - 1][0] : 0);
  const label = (s) => `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, "0")}`;

  function add(list) {  // pauses longer than two seconds are shortened, reading a session is not waiting for it
    for (const [t, text] of list) {
      const before = frames.length ? frames[frames.length - 1] : null;
      frames.push([before ? before[0] + Math.min(2, Math.max(0, t - before[2])) : 0, text, t]);
    }
  }
  function render() {
    let count = frames.findIndex((f) => f[0] > time);
    if (count < 0) count = frames.length;
    if (count < drawn || drawn < 0) { screen = new Screen(); drawn = 0; }
    for (; drawn < count; drawn++) screen.write(frames[drawn][1]);
    const text = screen.toString();
    if (pre.textContent !== text) { pre.textContent = text; pre.scrollTop = pre.scrollHeight; }
    slider.value = total() ? (time / total()) * 1000 : 1000;
    clock.textContent = label(time);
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
  async function refresh() {
    const data = await load(`${url}?after=${last}`), atEnd = time >= total();
    last = data.last; live = data.live; add(data.frames);
    if (atEnd && !playing) time = total();
    render();
    if (live) setTimeout(() => refresh().catch(() => {}), 2000);
  }
  refresh().catch(() => {});
}

document.addEventListener("submit", (event) => {
  const question = event.target.dataset.confirm;
  if (question && !confirm(question)) event.preventDefault();
});
if ($("#activity")) overview();
if ($("#player")) player($("#player"));
