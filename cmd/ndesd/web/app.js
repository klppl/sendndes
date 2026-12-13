"use strict";
// send n*des server: admin page. Same look and words as the Mac app.
// First visit: claim (setup code + password). Then a guided setup (reachability, connect),
// then a dashboard. Everything goes through api/* relative to this page (served at /admin/ on the sync
// port, or at / on a separate admin port); the server keeps all state.
(() => {
const app = document.getElementById("app");
// The setup code is never in a link (it would stay in logs and browser history): the owner types it.
const MIB = 1024 * 1024;
const SVGNS = "http://www.w3.org/2000/svg";

// ---------------- tiny DOM helpers ----------------

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  setAttrs(el, attrs);
  for (const kid of kids.flat()) if (kid != null && kid !== false) el.append(kid);
  return el;
}
function s(tag, attrs, ...kids) {
  const el = document.createElementNS(SVGNS, tag);
  setAttrs(el, attrs);
  for (const kid of kids.flat()) if (kid != null && kid !== false) el.append(kid);
  return el;
}
function setAttrs(el, attrs) {
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") el.setAttribute("class", v);
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (v === true) el.setAttribute(k, "");
    else if (v !== false && v != null) el.setAttribute(k, v);
  }
}
function fill(el, ...kids) { el.replaceChildren(...kids.flat().filter((k) => k != null && k !== false)); }

let toastTimer;
function toast(msg) {
  const t = document.getElementById("toast");
  t.textContent = msg;
  t.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove("show"), 2600);
}

async function api(method, path, body) {
  const opt = { method, headers: { "X-Ndes-Admin": "1" }, credentials: "same-origin" };
  if (body !== undefined) {
    opt.headers["Content-Type"] = "application/json";
    opt.body = JSON.stringify(body);
  }
  const res = await fetch(path.replace(/^\//, ""), opt);
  let data = {};
  try { data = await res.json(); } catch (_) { /* empty body */ }
  if (res.status === 401 && path !== "/api/login") { boot(); throw new Error("Please sign in again"); }
  if (!res.ok) throw new Error(sentence(data.error || "Something went wrong (" + res.status + ")"));
  return data;
}
function sentence(m) { m = String(m); return m.charAt(0).toUpperCase() + m.slice(1) + (/[.!?]$/.test(m) ? "" : "."); }

// Runs a button's action with a busy state. Errors go to `out` (a banner slot) or a toast.
async function act(btn, fn, out) {
  const label = btn.textContent;
  btn.disabled = true;
  if (out) fill(out);
  try { await fn(); }
  catch (e) { if (out) fill(out, banner("bad", e.message)); else toast(e.message); }
  finally { btn.disabled = false; if (btn.textContent !== label && btn.dataset.keep !== "1") btn.textContent = label; }
}

function banner(kind, ...text) { return h("div", { class: "banner " + kind, role: kind === "bad" ? "alert" : "status" }, h("span", {}, ...text)); }
function pill(kind, text) { return h("span", { class: "pill " + kind }, text); }
function btn(label, cls, onclick, extra) { return h("button", Object.assign({ class: "btn " + (cls || ""), type: "button", onclick }, extra || {}), label); }

function fmtBytes(n) {
  if (n == null || n < 0) return "unknown";
  const u = ["bytes", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1000 && i < u.length - 1) { n /= 1000; i++; }
  return (i ? n.toFixed(n < 10 ? 1 : 0) : n) + " " + u[i];
}
function ago(sec) {
  const d = Date.now() / 1000 - sec;
  if (d < 45) return "just now";
  if (d < 3600) return Math.round(d / 60) + " min ago";
  if (d < 86400) return Math.round(d / 3600) + " h ago";
  if (d < 172800) return "yesterday";
  return new Date(sec * 1000).toLocaleDateString(undefined, { month: "short", day: "numeric" });
}

// The Clipboard API only works over HTTPS or on localhost; the page is often opened over plain http on a LAN
// or Tailscale address, so fall back to copying from a hidden, selected text field.
async function copy(text, label) {
  try {
    if (!window.isSecureContext || !navigator.clipboard) throw new Error("no clipboard API");
    await navigator.clipboard.writeText(text);
  } catch (_) {
    if (!copyBySelection(text)) { toast("Couldn't copy. Select the text and copy it by hand."); return; }
  }
  toast(label + " copied");
}

function copyBySelection(text) {
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.setAttribute("readonly", "");
  ta.style.position = "fixed"; ta.style.top = "0"; ta.style.left = "0"; ta.style.opacity = "0";
  document.body.appendChild(ta);
  const prev = document.activeElement;
  ta.select();
  let ok = false;
  try { ok = document.execCommand("copy"); } catch (_) { ok = false; }
  ta.remove();
  if (prev && prev.focus) prev.focus();
  return ok;
}

// ---------------- Aster (same geometry as app/Sources/sendndes/Mascot.swift) ----------------

const ARM_ANGLES = [30, 90, 150];
function heartPath(cx, cy, r) {
  return `M${cx} ${cy + r * 0.9} C${cx - r * 1.9} ${cy - r * 0.2} ${cx - r * 0.9} ${cy - r * 1.6} ${cx} ${cy - r * 0.5}` +
    ` C${cx + r * 0.9} ${cy - r * 1.6} ${cx + r * 1.9} ${cy - r * 0.2} ${cx} ${cy + r * 0.9}Z`;
}
function aster(mood, size) {
  const L = 94, T = 23.5, O = 3.5;
  const arms = (cls, grow) => s("g", { class: cls }, ARM_ANGLES.map((a) =>
    s("rect", { x: 50 - (L + grow) / 2, y: 50 - (T + grow) / 2, width: L + grow, height: T + grow, rx: (T + grow) / 2, transform: `rotate(${a} 50 50)` })));
  const ex = [42.65, 57.35], ey = 46;
  const big = mood === "wow";
  const eyes = s("g", { class: "eyes" });
  for (const x of ex) {
    if (mood === "asleep") eyes.append(s("path", { class: "stroke", d: `M${x - 4.6} ${ey - 0.5} Q${x} ${ey + 3.5} ${x + 4.6} ${ey - 0.5}` }));
    else if (mood === "smitten") eyes.append(s("path", { class: "heart", d: heartPath(x, ey, 5) }));
    else {
      const rx = big ? 3.75 : 3.1, ry = big ? 5.25 : 4.4;
      eyes.append(s("ellipse", { class: "fill", cx: x, cy: ey, rx, ry }));
      eyes.append(s("circle", { class: "shine", cx: x + rx * 0.35, cy: ey - ry * 0.45, r: rx * 0.36 }));
    }
  }
  const mouths = {
    happy: () => s("path", { class: "stroke", d: "M44 55.2 Q50 61.2 56 55.2" }),
    asleep: () => s("path", { class: "stroke", d: "M47 57.3 Q50 58.6 53 57.3" }),
    wow: () => s("ellipse", { class: "fill", cx: 50, cy: 58.5, rx: 3, ry: 4 }),
    oops: () => s("circle", { class: "stroke", cx: 50, cy: 58, r: 2.4 }),
    working: () => s("path", { class: "stroke", d: "M46 57 Q50 59.6 54 57" }),
    smitten: () => s("path", { class: "fill", d: "M43 55 L57 55 Q56.4 63.5 50 63.5 Q43.6 63.5 43 55Z" }),
  };
  const hot = mood === "smitten";
  const face = s("g", { class: "face" }, eyes,
    s("circle", { class: "cheek", cx: hot ? 35.5 : 36, cy: 54.5, r: hot ? 3.75 : 2.5 }),
    s("circle", { class: "cheek", cx: hot ? 64.5 : 64, cy: 54.5, r: hot ? 3.75 : 2.5 }),
    (mouths[mood] || mouths.happy)());
  const extra = [];
  if (mood === "asleep") extra.push(s("text", { class: "zzz", x: 86, y: 24 }, "z"), s("text", { class: "zzz small", x: 95, y: 11 }, "z"));
  const svg = s("svg", { class: "aster " + mood, viewBox: "-6 -6 112 112", width: size, height: size, "aria-hidden": "true", focusable: "false" },
    s("g", { class: "body" }, s("g", { class: "arms" }, arms("outline", O * 2), arms("petal", 0)), face, extra));
  svg.addEventListener("click", () => { svg.classList.remove("poke"); void svg.getBoundingClientRect(); svg.classList.add("poke"); });
  return svg;
}

function wordmark() {
  return h("div", { class: "brand" }, aster("happy", 40),
    h("span", { class: "wordmark" }, "send n", h("span", { class: "ast" }, "*"), "des"), h("span", { class: "tag" }, "server"));
}

// ---------------- claim (first visit) and sign-in ----------------

function claimScreen() {
  const code = h("input", { id: "code", class: "code", autocomplete: "off", spellcheck: "false", placeholder: "XXXXX-XXXXX", maxlength: "11", "aria-describedby": "code-help" });
  const pw = h("input", { id: "pw", type: "password", autocomplete: "new-password" });
  const pw2 = h("input", { id: "pw2", type: "password", autocomplete: "new-password" });
  const cLen = h("li", {}, "At least 10 characters");
  const cSame = h("li", {}, "Both passwords match");
  const cCode = h("li", {}, "Setup code has 10 characters");
  const out = h("div", {});
  const go = btn("Claim this server", "primary", () => act(go, async () => {
    await api("POST", "/api/setup", { code: code.value, password: pw.value });
    boot();
  }, out));
  const update = () => {
    const raw = code.value.toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 10);
    const fmt = raw.length > 5 ? raw.slice(0, 5) + "-" + raw.slice(5) : raw;
    if (code.value !== fmt) code.value = fmt;
    const ok = [raw.length === 10, pw.value.length >= 10, pw.value !== "" && pw.value === pw2.value];
    cCode.classList.toggle("met", ok[0]); cLen.classList.toggle("met", ok[1]); cSame.classList.toggle("met", ok[2]);
    go.disabled = !ok.every(Boolean);
  };
  for (const el of [code, pw, pw2]) el.addEventListener("input", update);
  pw2.addEventListener("keydown", (e) => { if (e.key === "Enter" && !go.disabled) go.click(); });
  update();
  fill(app, h("section", { class: "sticker card narrow" },
    h("div", { class: "hero-title" }, aster("wow", 104),
      h("h1", {}, "Hi! Let's claim this server."),
      h("p", { class: "soft" }, "Prove it's yours with the one-time setup code, then choose a password for this page.")),
    h("label", { class: "field", for: "code" }, h("span", { class: "field-label" }, "Setup code"), code),
    h("details", { class: "plain", id: "code-help" }, h("summary", {}, "Where's the code?"),
      h("p", { class: "small" }, "It is never printed. On the server run ", h("code", {}, "ndesd setup-code"),
        "; with Docker: ", h("code", {}, "docker compose exec ndesd /ndesd setup-code"),
        ". It is the file ", h("code", {}, "setup-code"), " in the data folder (readable only by the server) and works once.")),
    h("label", { class: "field", for: "pw" }, h("span", { class: "field-label" }, "Admin password"), pw),
    h("label", { class: "field", for: "pw2" }, h("span", { class: "field-label" }, "Repeat password"), pw2),
    h("ul", { class: "checks" }, cCode, cLen, cSame),
    out,
    h("div", { class: "actions" }, h("span", { class: "grow" }), go)));
  (code.value.length === 11 ? pw : code).focus();
}

function loginScreen() {
  const pw = h("input", { id: "pw", type: "password", autocomplete: "current-password", placeholder: "Admin password", "aria-label": "Admin password" });
  const go = h("button", { class: "go", type: "button", "aria-label": "Sign in", disabled: true }, "→");
  const out = h("div", {});
  const card = h("section", { class: "sticker card narrow" });
  const submit = async () => {
    await act(go, async () => {
      try { await api("POST", "/api/login", { password: pw.value }); }
      catch (e) { pw.value = ""; card.classList.remove("shake"); void card.offsetWidth; card.classList.add("shake"); throw e; }
      boot();
    }, out);
    go.disabled = pw.value === "";
  };
  go.addEventListener("click", submit);
  pw.addEventListener("input", () => { go.disabled = pw.value === ""; });
  pw.addEventListener("keydown", (e) => { if (e.key === "Enter" && pw.value) submit(); });
  fill(card,
    h("div", { class: "hero-title" }, aster("asleep", 104),
      h("h1", {}, "The server is napping."),
      h("p", { class: "soft" }, "Your admin password wakes this page up.")),
    h("div", { class: "inline-field" }, pw, go),
    out);
  fill(app, card);
  pw.focus();
}

// ---------------- shared state ----------------

let S = null;            // last /api/status
let ifaces = [];
let poll = null;
let view = null;         // {name, redraw()} of what is on screen

async function refresh() {
  S = await api("GET", "/api/status");
  if (view && view.redraw) view.redraw();
}
function startPolling(ms) {
  clearInterval(poll);
  poll = setInterval(() => { if (!document.hidden) refresh().catch(() => {}); }, ms);
}

function splitListen(l) {
  const i = l.lastIndexOf(":");
  return [l.slice(0, i).replace(/^\[|\]$/g, ""), l.slice(i + 1)];
}
function isLoop(host) { return host === "127.0.0.1" || host === "localhost" || host === "::1"; }

// The address devices use. A wildcard listen uses the name this page was opened with.
function connectURL() {
  const pub = (S.sync.settings.public_url || "").replace(/\/$/, "");
  if (pub) return { url: pub, guessed: false, loopback: false };
  const [host, port] = splitListen(S.sync.settings.listen);
  let name = host, guessed = false;
  if (host === "0.0.0.0" || host === "::" || host === "") { name = location.hostname; guessed = true; }
  if (isLoop(host)) name = "127.0.0.1";
  if (name.includes(":")) name = "[" + name + "]";
  return { url: (S.sync.settings.tls_cert ? "https" : "http") + "://" + name + ":" + port, guessed, loopback: isLoop(host) };
}

// On one port this page lives under /admin of the address devices use.
function adminNote(c) {
  return S.sync.one_port ? h("p", { class: "soft small" }, "This admin page is at ", h("span", { class: "url" }, c.url + "/admin"),
    " (from this machine, your network or your tailnet).") : null;
}

function topBar(withSignOut) {
  return h("header", { class: "top" }, wordmark(),
    withSignOut ? btn("Sign out", "quiet small", (e) => act(e.currentTarget, async () => {
      await api("POST", "/api/logout"); clearInterval(poll); boot();
    })) : null);
}

// ---------------- pieces used by setup and the dashboard ----------------

function serveCmd(port) { return "tailscale serve --bg --https=443 http://127.0.0.1:" + port; }

// Checks the address devices use with the apps' own rules. The iPhone takes only https with a real DNS name
// (no IP address, no single-word name). The Mac also takes plain http, but only to this machine (127.x, ::1)
// or a Tailscale address (100.64–100.127), written as an IP address.
// level: ok (Mac and iPhone), mac (Mac only), bad, empty.
function checkAddress(raw, port) {
  raw = raw.trim();
  if (!raw) return { level: "empty" };
  const httpsTip = " Use an https address: with Tailscale on this machine, run " + serveCmd(port) +
    " and use https://<machine>.<tailnet>.ts.net.";
  const bad = (msg) => ({ level: "bad", msg });
  if (raw.length > 300 || !/^[\x21-\x7e]+$/.test(raw) || /[%\\]/.test(raw))
    return bad("That doesn't look like an address. Type it like https://myserver.example.ts.net.");
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) raw = "https://" + raw;
  let u;
  try { u = new URL(raw); } catch (_) { return bad("That doesn't look like an address. Type it like https://myserver.example.ts.net."); }
  const rest = raw.slice(raw.indexOf("//") + 2);
  if (/^[^/]*:(\/|$)/.test(rest)) return bad("The port after the colon is missing. Leave out the colon, or add the port.");
  if (/[@?#]/.test(rest) || u.pathname !== "/")
    return bad("Type only the address, without a path or anything after it: like https://myserver.example.ts.net.");
  const host = u.hostname;
  const port_ = u.port ? ":" + u.port : "";
  const v4 = /^\d+\.\d+\.\d+\.\d+$/.test(host) ? host.split(".").map(Number) : null;
  const isIP = v4 || host.startsWith("[");
  const loop = (v4 && v4[0] === 127) || host === "[::1]";
  const ts = v4 && v4[0] === 100 && v4[1] >= 64 && v4[1] <= 127;
  if (u.protocol === "https:") {
    if (isIP) return bad("Use a name, not an IP address: the iPhone only connects to a name with an https certificate." + httpsTip);
    const labels = host.split(".");
    const okLabel = (l) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(l);
    if (labels.length < 2 || !labels.every(okLabel) || /^\d+$/.test(labels[labels.length - 1]))
      return bad("Use the full name, like myserver.tailnet-name.ts.net: the iPhone won't connect to a single word or an unusual name.");
    return { level: "ok", url: "https://" + host + port_, msg: "Works for the Mac and the iPhone." };
  }
  if (u.protocol === "http:") {
    const url = "http://" + host + port_;
    if (loop) return { level: "mac", url, msg: "Only a Mac app on this same machine can use this. The iPhone and other computers need https." + httpsTip };
    if (ts) return { level: "mac", url, msg: "Works for the Mac over Tailscale. The iPhone needs https." + httpsTip };
    return bad("Plain http only works for the Mac, and only to a Tailscale address (100.x.y.z) or this machine." + httpsTip);
  }
  return bad("The address must start with https://." + httpsTip);
}

// A sensible first value for the address: what is saved, or this page's name if it is a Tailscale name
// (tailscale serve gives the same name https). Never a guess like the SSH tunnel's 127.0.0.1.
function suggestedAddress(st) {
  if (st.public_url) return st.public_url;
  return /\.ts\.net$/i.test(location.hostname) ? "https://" + location.hostname.toLowerCase() : "";
}

// Reachability: a choice between situations, not between raw addresses.
function reachForm(opts) {
  const st = S.sync.settings;
  const [curHost, curPort] = splitListen(st.listen);
  // One port: devices and this page share the server's own address; there is nothing to pick here.
  const onePort = !!S.sync.one_port;
  const choices = [];
  if (onePort) {
    choices.push({ host: curHost, ack: "none" });
  } else if (S.container) {
    // Inside a container only the port mapping matters; 127.0.0.1 here would be the container's own.
    choices.push({ host: "0.0.0.0", badge: "px", glyph: "⇄", title: "Docker port mapping", rec: true, ack: "ask",
      desc: "The compose file publishes the sync port on 127.0.0.1:8485 of the host. tailscale serve (or another HTTPS proxy) on the host forwards to it." });
    for (const i of ifaces.filter((x) => x.kind === "tailscale"))
      choices.push({ host: i.addr, badge: "ts", glyph: "T", title: "Tailscale in this container · " + i.addr, ack: "implicit",
        desc: "Only if Tailscale runs inside this container. Plain http: the Mac can use it, the iPhone can't." });
  } else {
    choices.push({ host: "127.0.0.1", badge: "px", glyph: "⇄", title: "HTTPS proxy on this machine", rec: true, ack: "none",
      desc: "tailscale serve, Caddy or Cloudflare Tunnel adds HTTPS and forwards to this machine. Works for the Mac and the iPhone. Nothing else can reach it directly." });
    for (const i of ifaces.filter((x) => x.kind === "tailscale"))
      choices.push({ host: i.addr, badge: "ts", glyph: "T", title: "Tailscale, plain http · " + i.addr, ack: "implicit",
        desc: "Macs on the same tailnet reach " + i.addr + " directly. The iPhone needs https, so it can't use this." });
    for (const i of ifaces.filter((x) => x.kind === "lan"))
      choices.push({ host: i.addr, badge: "lan", glyph: "⌂", title: "Local network · " + i.addr, ack: "ask",
        desc: "Plain http on this network. The apps only use it with an HTTPS proxy in front." });
    for (const i of ifaces.filter((x) => x.kind === "public"))
      choices.push({ host: i.addr, badge: "all", glyph: "!", title: "Public address · " + i.addr, ack: "ask",
        desc: "Reachable from the internet over plain HTTP. Not recommended without HTTPS." });
    choices.push({ host: "0.0.0.0", badge: "all", glyph: "✱", title: "Every network interface", ack: "ask",
      desc: "When your firewall decides who gets in. The apps still need an https address in front." });
  }
  if (!choices.some((c) => c.host === curHost))
    choices.push({ host: curHost, badge: "lan", glyph: "•", title: "Saved address · " + curHost, ack: isLoop(curHost) ? "none" : "ask", desc: "The address set earlier." });

  let pick = choices.find((c) => c.host === curHost) || choices[0];
  const ack = h("input", { type: "checkbox", id: "ack" });
  ack.checked = !!st.ack_plain_http;
  const ackRow = h("label", { class: "check", for: "ack" }, ack,
    h("span", {}, "I understand traffic to this address isn't encrypted by send n*des, and I trust this network (or there's HTTPS in front)."));
  const port = h("input", { id: "port", type: "number", min: "1", max: "65535", value: curPort });
  const pubIn = h("input", { id: "pub", type: "text", spellcheck: "false", autocomplete: "off", inputmode: "url",
    placeholder: "https://myserver.tailnet-name.ts.net", value: suggestedAddress(st), "aria-describedby": "pub-check" });
  const verdict = h("div", { id: "pub-check", "aria-live": "polite" });
  // A public tunnel (Cloudflare Tunnel) in front: trust it to name each client, so rate limits count each
  // phone and not the tunnel as one. Its address is this machine, or a Docker network inside a container.
  const tunnelDefault = S.container ? "172.16.0.0/12" : "127.0.0.1, ::1";
  const tunnel = h("input", { type: "checkbox", id: "tunnel", disabled: !!S.sync.trusted_from_env });
  tunnel.checked = !!S.sync.trusted_proxies_in_force;
  const tunnelRow = h("label", { class: "check", for: "tunnel" }, tunnel,
    h("span", {}, "A public tunnel or proxy (Cloudflare Tunnel) forwards to this server",
      S.sync.trusted_from_env ? " (set by NDESD_TRUSTED_PROXIES on the server)" : "",
      ". Phones can pair and send through it. Approving devices and fetching files from the Mac then work only over Tailscale or your network, unless NDESD_OWNER_VIA_PROXY=1 is set behind Cloudflare Access."));
  const out = h("div", {});
  // What devices will use: the typed address, or this server's own Tailscale address when that was picked.
  function checked() {
    const typed = pubIn.value.trim();
    if (!typed && !onePort && /^100\./.test(pick.host)) return checkAddress("http://" + pick.host + ":" + port.value, port.value);
    return checkAddress(typed, port.value);
  }
  const list = h("div", { class: "choices", role: "radiogroup", "aria-label": "Reachability" });

  function draw() {
    fill(list, choices.map((c, n) => {
      const radio = h("input", { type: "radio", name: "reach", id: "reach" + n, checked: c === pick });
      radio.addEventListener("change", () => { pick = c; draw(); });
      return h("label", { class: "choice" + (c === pick ? " on" : ""), for: "reach" + n }, radio,
        h("span", { class: "badge " + c.badge, "aria-hidden": "true" }, c.glyph),
        h("span", { class: "t" }, c.title, c.rec ? h("span", { class: "rec" }, "Recommended") : null),
        h("span", { class: "d" }, c.desc),
        c === pick && c.ack === "ask" ? h("span", { class: "more" }, ackRow) : null);
    }));
    update();
  }
  function update() {
    const c = checked();
    const kind = { ok: "ok", mac: "warn", bad: "bad" }[c.level] || "info";
    fill(verdict, c.level === "empty"
      ? banner(opts.requireAddress ? "info" : "warn", "Type the https address your devices will use. With Tailscale on this machine, run ",
          h("code", {}, serveCmd(port.value)), " and use https://<machine>.<tailnet>.ts.net.")
      : banner(kind, c.msg));
    const addrBlocks = c.level === "bad" || (opts.requireAddress && c.level === "empty");
    save.disabled = addrBlocks || (!onePort && pick.ack === "ask" && !ack.checked && !st.tls_cert);
  }
  ack.addEventListener("change", update);
  pubIn.addEventListener("input", update);
  port.addEventListener("input", update);

  const save = btn(opts.saveLabel || "Save", "primary", () => act(save, async () => {
    const host = pick.host.includes(":") ? "[" + pick.host + "]" : pick.host;
    const now = S.sync.settings;
    S.sync = await api("POST", "/api/settings", Object.assign({}, now, {
      listen: host + ":" + port.value,
      ack_plain_http: pick.ack === "implicit" || (pick.ack === "ask" && ack.checked),
      tls_cert: now.tls_cert || "", tls_key: now.tls_key || "",
      public_url: pubIn.value.trim() ? (checked().url || pubIn.value.trim()) : "",
      trusted_proxies: S.sync.trusted_from_env ? (now.trusted_proxies || "") : (tunnel.checked ? (now.trusted_proxies || tunnelDefault) : ""),
    }));
    if (!S.sync.running && !S.sync.stopped) await api("POST", "/api/server/start").catch(() => {});
    await refresh();
    if (S.sync.error) throw new Error(sentence(S.sync.error));
    if (opts.onSaved) opts.onSaved(); else toast("Saved. The inbox is listening on " + connectURL().url);
  }, out));
  draw();
  return h("div", {}, onePort ? h("p", { class: "soft small" }, "This server listens on " + st.listen +
      " for your devices and this page (at /admin). Put an HTTPS proxy in front, for example ",
      h("code", {}, serveCmd(curPort)), ", and type its address below.") : list,
    h("label", { class: "field", for: "pub" }, h("span", { class: "field-label" }, "Address your devices use"), pubIn,
      h("span", { class: "soft small" }, "The https address of this inbox, as your devices type it. The iPhone only connects to https with a full name.")),
    verdict,
    tunnelRow,
    onePort ? null : h("details", { class: "plain" }, h("summary", {}, "Port"),
      h("label", { class: "field", for: "port" }, h("span", { class: "field-label" }, "Sync port (not this page's port)"), port)),
    out, h("div", { class: "actions" }, opts.back || null, h("span", { class: "grow" }), save));
}

// ---------------- device pairing ----------------

function fmtCode(c) { return c.length === 6 ? c.slice(0, 3) + " " + c.slice(3) : c; }
function roleText(r) {
  return r === "both" ? "Mac · full access" : r === "pull" ? "Reads the inbox" : r === "upload+read" ? "Phone · sends, reads the vault"
    : r === "read" ? "Reads the vault" : "Phone · can only send";
}
const canBeReader = (r) => r === "upload" || r === "upload+read" || r === "read";
function mmss(sec) { return Math.floor(sec / 60) + ":" + String(sec % 60).padStart(2, "0"); }

// Add a device: open the window for a phone (send only) or the Mac (full access), compare the code on the device
// with the code here, approve. A device asking for another role than the window's is refused by the server.
// Also lists the devices.
function pairingPanel(opts) {
  const openFor = (role) => (e) => act2(e.currentTarget, () => api("POST", "/api/pairing/open", { minutes: 10, role }));
  const root = h("div", { class: "pairing" });
  const act2 = (b, fn) => act(b, async () => { S.pairing = await fn(); redraw(); });
  function redraw() {
    const p0 = S.pairing || {};
    const p = { open: !!p0.open, seconds_left: p0.seconds_left || 0, role: p0.role || "upload", requests: p0.requests || [], devices: p0.devices || [] };
    const what = p.role === "both" ? "your Mac (full access)" : "a phone (can only send)";
    const reqs = p.requests.map((r) => h("li", { class: "pairreq" },
      h("span", { class: "paircode", "aria-label": "Code " + r.code.split("").join(" ") }, fmtCode(r.code)),
      h("span", { class: "pairwho" }, h("b", {}, r.label), h("span", { class: "soft small" }, roleText(r.role))),
      h("span", { class: "btns" },
        btn("Approve", "small primary", (e) => act2(e.currentTarget, () => api("POST", "/api/pairing/" + r.id + "/approve"))),
        btn("Deny", "small danger", (e) => act2(e.currentTarget, () => api("POST", "/api/pairing/" + r.id + "/deny"))))));
    const vaultOn = S.sync && S.sync.storage === "vault";
    const devs = p.devices.map((d) => h("li", {},
      h("span", { class: "id" }, d.label), h("span", { class: "meta" }, roleText(d.role)),
      vaultOn && canBeReader(d.role) ? h("label", { class: "readtoggle soft small", title: "Lets this device fetch the server's encrypted copy of the vault. It opens it only with the vault key, which you give it from the Mac app." },
        h("input", { type: "checkbox", checked: !!d.read, onchange: (e) => {
          const allow = e.currentTarget.checked;
          if (allow && !confirm("Let " + d.label + " read the vault copy? With the vault key from your Mac it can then open every file in the vault.")) { e.currentTarget.checked = false; return; }
          act2(e.currentTarget, () => api("POST", "/api/devices/" + encodeURIComponent(d.label) + "/read", { allow }));
        } }), "Can read the vault") : null,
      h("button", { class: "btn quiet small danger", type: "button", "aria-label": "Remove " + d.label, onclick: (e) => act2(e.currentTarget, async () => {
        if (!confirm("Remove " + d.label + "? It can't send files until it connects again.")) return S.pairing;
        return api("DELETE", "/api/devices/" + encodeURIComponent(d.label));
      }) }, "Remove")));
    fill(root,
      p.open
        ? h("div", { class: "banner wait", role: "status" }, h("i", { class: "spinner", "aria-hidden": "true" }),
            h("span", {}, "Ready for " + what + " (" + mmss(p.seconds_left) + " left). " + (p.role === "both"
              ? "Open send n*des on the Mac, type this server's address and press Connect; it shows a code."
              : "On your Mac open send n*des → Settings → Devices → Show QR code, and scan it with the phone; the phone then shows a code.")
              + " When the same code appears here, check it is the device you expect, then press Approve."),
            btn("Close", "small", (e) => act2(e.currentTarget, () => api("POST", "/api/pairing/close"))))
        : h("div", { class: "actions" }, btn("Add a phone", "primary", openFor("upload")), btn("Add a Mac", "", openFor("both")),
            h("span", { class: "soft small" }, "Opens a 10 minute window for that kind of device only. Nothing can connect while it is closed. A phone's QR code comes from the Mac app (Settings → Devices), because it carries a key only your vault has; this page only approves it.")),
      reqs.length ? h("ul", { class: "pairreqs" }, reqs) : (p.open ? h("p", { class: "soft small" }, "No requests yet.") : null),
      opts && opts.hideDevices ? null : h("div", {},
        h("span", { class: "field-label" }, "Connected devices"),
        devs.length ? h("ul", { class: "files" }, devs) : h("p", { class: "soft small" }, "None yet.")));
  }
  redraw();
  return { el: root, redraw };
}

// ---------------- guided setup ----------------

function stepper(now) {
  const names = ["Reachability", "Connect your devices"];
  return h("ol", { class: "steps", "aria-label": "Setup progress" }, names.map((n, i) =>
    h("li", { class: i < now ? "done" : i === now ? "now" : "", "aria-current": i === now ? "step" : false },
      h("span", { class: "dot" }, i < now ? "✓" : String(i + 1)), h("span", {}, n))));
}

function setupFlow(start) {
  let step = start;
  const box = h("div", { class: "wizard" });
  fill(app, topBar(true), box);

  function draw() {
    if (step === 0) {
      fill(box, stepper(0), h("section", { class: "sticker card" },
        h("div", { class: "hero-title" }, aster("happy", 92), h("h2", {}, "How will your devices reach it?"),
          h("p", { class: "soft" }, "Pick the situation that matches yours. You can change it later.")),
        reachForm({ saveLabel: "Continue", requireAddress: true, onSaved: () => { step = 1; draw(); } })));
      view = { redraw() {} };
      startPolling(5000);
    } else {
      const c = connectURL();
      const live = pairingPanel();
      const done = btn("Finish", "primary", () => act(done, async () => {
        S.sync = await api("POST", "/api/setup/finish");
        dashboard();
      }));
      fill(box, stepper(1), h("section", { class: "sticker card" },
        h("div", { class: "hero-title" }, aster("happy", 92), h("h2", {}, "Connect your Mac"),
          h("p", { class: "soft" }, "In the Mac app open Settings → Server, type this address and press Connect.")),
        h("span", { class: "field-label" }, "Server address"),
        h("div", { class: "copyrow" }, h("span", { class: "val" }, c.url),
          h("span", { class: "btns" }, btn("Copy", "small primary", () => copy(c.url, "Address")))),
        c.guessed ? banner("info", "This server listens on every interface, so the address uses the name you opened this page with. Use whatever name your devices reach this machine by.") : null,
        c.loopback ? banner("info", "This address only works on this machine. With a proxy (tailscale serve, Caddy, a tunnel), give your devices the proxy's https address instead.") : null,
        adminNote(c),
        h("p", { class: "soft" }, "The Mac shows a code. When the same code appears here, press Approve."),
        live.el,
        h("div", { class: "actions" }, btn("Back", "quiet", () => { step = 0; draw(); }), h("span", { class: "grow" }), done)));
      view = { redraw() { live.redraw(); startPolling(S.pairing && S.pairing.open ? 2000 : 5000); } };
      startPolling(2000);
      // Open the window for new devices right away, so the Mac's Connect isn't turned away.
      if (!(S.pairing && S.pairing.open && S.pairing.role === "both"))
        api("POST", "/api/pairing/open", { minutes: 10, role: "both" }).then((p) => { S.pairing = p; live.redraw(); }).catch((e) => toast(e.message));
    }
  }
  draw();
}

// ---------------- dashboard ----------------

function heroState() {
  const { sync } = S;
  const c = connectURL();
  if (!sync.running && sync.error)
    return { mood: "oops", pill: pill("bad", "Error"), title: "The inbox couldn't start.", text: sentence(sync.error), act: "start", actLabel: "Try again" };
  if (!sync.running)
    return { mood: "asleep", pill: pill("off", "Closed"), title: "Your inbox is closed.", text: "Devices can't send files until you open it.", act: "start", actLabel: "Open the inbox" };
  if (c.loopback)
    return { mood: "happy", pill: pill("ok", "Open"), title: "Open on this machine.", text: "Right if a proxy (tailscale serve, Caddy, a tunnel) forwards to it." + (sync.one_port ? "" : " Otherwise pick a network under Reachability."), url: c.url, act: "stop", actLabel: "Close" };
  return { mood: "happy", pill: pill("ok", "Open"), title: "Your inbox is open.", text: "Devices send to", url: c.url, act: "stop", actLabel: "Close" };
}

function dashboard() {
  const hero = h("section", { class: "sticker hero" });
  const inbox = h("section", { class: "sticker card" });
  const pairingUI = pairingPanel();
  const connect = h("section", { class: "sticker card" },
    h("div", { class: "card-head" }, h("h2", {}, "Devices")),
    h("p", { class: "soft small" }, "Connect a Mac or a phone: it shows a code, you compare it here and approve."),
    h("div", {}));
  const connectBody = connect.lastChild;
  const addr = h("div", {});
  fill(connectBody, addr, pairingUI.el);
  let lastKey = "";

  function drawHero() {
    const st = heroState();
    const action = btn(st.actLabel, st.act === "start" ? "primary" : "", () => act(action, async () => {
      if (st.act === "stop" && !confirm("Close the inbox? Devices can't send until you open it again. Files already waiting stay.")) return;
      S.sync = await api("POST", "/api/server/" + st.act);
      await refresh();
      toast(st.act === "stop" ? "Inbox closed" : "Inbox open");
    }));
    fill(hero, aster(st.mood, 84),
      h("div", {}, h("div", { class: "card-head" }, h("h1", {}, st.title)), st.pill,
        h("p", { class: "soft" }, st.text, st.url ? " " : null, st.url ? h("span", { class: "url" }, st.url) : null)),
      h("div", { class: "hero-actions" }, action));
  }

  function drawInbox() {
    const files = S.files || [];
    const del = (f) => (e) => act(e.currentTarget, async () => {
      if (!confirm("Delete this file from the server? It hasn't reached your vault yet and can't be recovered.")) return;
      await api("DELETE", "/api/inbox/" + f.id); await refresh(); toast("Deleted");
    });
    fill(inbox,
      h("div", { class: "card-head" }, h("h2", {}, "Waiting in the inbox")),
      h("div", { class: "stats" },
        h("div", { class: "stat" }, h("b", {}, String(S.file_count)), h("span", {}, S.file_count === 1 ? "file" : "files")),
        h("div", { class: "stat" }, h("b", {}, fmtBytes(S.file_bytes)), h("span", {}, "used")),
        h("div", { class: "stat" }, h("b", {}, fmtBytes(S.free_bytes)), h("span", {}, "disk free"))),
      files.length
        ? h("ul", { class: "files" }, files.map((f) => h("li", {},
            h("span", { class: "id", title: f.id }, f.id.slice(0, 8)),
            h("span", { class: "meta" }, fmtBytes(f.size) + " · " + ago(f.mtime)),
            h("button", { class: "btn quiet small danger icon-btn", type: "button", "aria-label": "Delete " + f.id.slice(0, 8), title: "Delete", onclick: del(f) }, "✕"))))
        : h("div", { class: "empty" }, aster("asleep", 64), h("b", {}, "Nothing waiting."),
            h("p", { class: "soft small" }, "Your vault pulls files in when it unlocks.")),
      S.file_count > files.length ? h("p", { class: "note" }, "Showing the newest " + files.length + " of " + S.file_count + ".") : null,
      files.length ? h("p", { class: "note" }, "Names stay encrypted until the files are in your vault, so they're listed by id.") : null);
  }

  function drawConnect() {
    pairingUI.redraw();
    const c = connectURL();
    if (c.url === lastKey) return;
    lastKey = c.url;
    fill(addr, h("span", { class: "field-label" }, "Server address"),
      h("div", { class: "copyrow" }, h("span", { class: "val" }, c.url), h("span", { class: "btns" }, btn("Copy", "small primary", () => copy(c.url, "Address")))),
      c.loopback ? banner("info", "This address only works on this machine. With a proxy (tailscale serve, Caddy, a tunnel), give your devices the proxy's https address instead.") : null,
      adminNote(c));
  }

  function settings() {
    const panel = (title, desc, body, open) => h("details", { class: "sticker", open }, h("summary", {}, h("span", { class: "t" }, title), h("span", { class: "d" }, desc)), h("div", { class: "body" }, body));
    const cur = h("input", { id: "curpw", type: "password", autocomplete: "current-password" });
    const nw = h("input", { id: "newpw", type: "password", autocomplete: "new-password" });
    const pwOut = h("div", {});
    const pwGo = btn("Change password", "", () => act(pwGo, async () => {
      if (nw.value.length < 10) throw new Error("Use at least 10 characters.");
      await api("POST", "/api/password", { current: cur.value, new: nw.value });
      cur.value = nw.value = "";
      fill(pwOut, banner("ok", "Password changed. Other browsers were signed out."));
    }, pwOut));
    return h("div", {},
      h("div", { class: "section-title" }, h("h2", {}, "Settings")),
      panel("Reachability", "Where your devices connect", reachForm({ saveLabel: "Save and apply" })),
      S.sync.one_port ? panel("Limits", "File size, queue length", limitsForm())
        : panel("Limits and HTTPS", "File size, queue length, certificate", limitsForm()),
      panel("Storage", S.sync.storage === "vault" ? "Inbox and an encrypted copy of the vault" : "Inbox only", storageForm()),
      panel("Start over", "Remove devices or settings and set up again", startOver()),
      S.password_from_env ? panel("Admin password", "Set on the server",
        h("p", { class: "soft small" }, "The password comes from NDESD_ADMIN_PASSWORD on the server. To change it, change that and restart the server."))
      : panel("Admin password", "For this page", h("div", {},
        h("div", { class: "row" },
          h("label", { class: "field", for: "curpw" }, h("span", { class: "field-label" }, "Current password"), cur),
          h("label", { class: "field", for: "newpw" }, h("span", { class: "field-label" }, "New password (10+ characters)"), nw)),
        pwOut, h("div", { class: "actions" }, pwGo))));
  }

  fill(app, topBar(true), hero, h("div", { class: "grid2" }, inbox, connect), settings(),
    h("footer", {}, h("p", { class: "soft small" }, "This page only answers this machine, your local network and Tailscale.")));
  view = { redraw() { drawHero(); drawInbox(); drawConnect(); } };
  view.redraw();
  startPolling(5000);
}

// Start over: pick what to remove, then the guided setup comes back. The admin password stays.
function startOver() {
  const opts = [
    ["devices", "Remove every connected device", "They stop working at once and have to connect again.", true],
    ["settings", "Reset reachability and limits", "Address, port, file limits and HTTPS go back to the defaults.", true],
    ["files", "Delete the files waiting in the inbox", "They haven't reached your vault yet and can't be recovered.", false],
  ];
  if (S.sync && S.sync.vault_files > 0) opts.push(["vault", "Delete the server's copy of the vault", "Readers lose access to it; your Mac keeps the vault and can send it again.", false]);
  const boxes = {};
  const list = h("div", { class: "resetopts" }, opts.map(([k, title, desc, on]) => {
    boxes[k] = h("input", { type: "checkbox", id: "reset-" + k, checked: on });
    return h("label", { class: "resetopt", for: "reset-" + k }, boxes[k], h("span", {}, h("b", {}, title), h("span", { class: "soft small" }, desc)));
  }));
  const out = h("div", {});
  const go = btn("Start over", "danger", () => act(go, async () => {
    const body = {}; for (const [k] of opts) body[k] = boxes[k].checked;
    if (!Object.values(body).some(Boolean) && !confirm("Show the guided setup again without removing anything?")) return;
    if (Object.values(body).some(Boolean) && !confirm("Start over? What you ticked is removed and the setup begins again. Your admin password stays.")) return;
    await api("POST", "/api/reset", body);
    clearInterval(poll);
    toast("Starting over");
    await mainScreen();
  }, out));
  return h("div", {}, h("p", { class: "soft small" }, "Tick what to remove. Nothing is removed that you leave unticked. You stay signed in."), list, out, h("div", { class: "actions" }, go));
}

// What the server keeps: inbox only, or also an encrypted copy of the vault that the owner's Mac uploads and
// devices the owner allows can read. NDESD_STORAGE on the server overrides this setting.
function storageForm() {
  const st = S.sync;
  const out = h("div", {});
  const radio = (mode, title, desc) => h("label", { class: "resetopt", for: "storage-" + mode },
    h("input", { type: "radio", name: "storage", id: "storage-" + mode, value: mode, checked: st.storage === mode, disabled: !!st.storage_from_env }),
    h("span", {}, h("b", {}, title), h("span", { class: "soft small" }, desc)));
  const choices = h("div", { class: "resetopts" },
    radio("inbox", "Inbox only", "Files from your devices wait here only until your Mac pulls them, then they're deleted. The server holds nothing else."),
    radio("vault", "Keep an encrypted copy of the vault", "Your Mac also uploads the vault here, encrypted as it is on the Mac, and keeps it current. Devices you allow can read it. The server never has the key, but it does see how many files there are, their sizes and when they change."));
  const save = btn("Save and apply", "primary", () => act(save, async () => {
    const pick = choices.querySelector("input[name=storage]:checked");
    if (!pick || pick.value === st.storage) return;
    if (pick.value === "inbox" && st.vault_files > 0 &&
      !confirm("Stop keeping the vault copy? Readers can no longer fetch it. The copy stays on disk until you delete it below.")) return;
    S.sync = await api("POST", "/api/storage", { mode: pick.value });
    toast("Storage: " + S.sync.storage);
    fill(out, banner("ok", S.sync.storage === "vault"
      ? "Saved. Your Mac app uploads the vault the next time it is unlocked (Settings > Server)."
      : "Saved. The server keeps only the inbox."));
  }, out));
  const del = st.vault_files > 0 ? btn("Delete the copy", "danger", () => act(del, async () => {
    if (!confirm("Delete the server's copy of the vault (" + st.vault_files + " files, " + fmtBytes(st.vault_bytes) + ")? Your Mac keeps the vault. Readers lose access until the Mac sends it again.")) return;
    S.sync = await api("POST", "/api/vault/delete");
    toast("Vault copy deleted");
    fill(out, banner("ok", "Deleted."));
  }, out)) : null;
  return h("div", {},
    st.storage_from_env ? banner("info", "Set on the server with NDESD_STORAGE=" + st.storage + ". To change it, change that and restart the server.") : null,
    choices,
    st.storage === "vault" || st.vault_files > 0
      ? h("p", { class: "note" }, st.vault_files > 0 ? "The copy holds " + st.vault_files + " files, " + fmtBytes(st.vault_bytes) + "." : "No copy yet. Your Mac sends it the next time the vault is unlocked.")
      : null,
    h("p", { class: "soft small" }, "Keep your Mac's vault and a backup somewhere else: this copy is for reading, not a backup. Whoever controls the server can delete it or show readers an older version."),
    out, h("div", { class: "actions" }, st.storage_from_env ? null : save, del));
}

function limitsForm() {
  const st = S.sync.settings;
  const maxUp = h("input", { id: "maxup", type: "number", min: "1", value: String(Math.round(st.max_upload_bytes / MIB)) });
  const maxFiles = h("input", { id: "maxfiles", type: "number", min: "1", value: String(st.max_inbox_files) });
  const conc = h("input", { id: "conc", type: "number", min: "1", max: "64", value: String(st.max_concurrent_uploads) });
  const age = h("input", { id: "maxage", type: "number", min: "1", max: "3650", value: String(S.sync.max_inbox_age_days_in_force || 30), disabled: !!S.sync.age_from_env });
  const proxies = h("input", { id: "proxies", type: "text", spellcheck: "false", autocomplete: "off", placeholder: "none",
    value: S.sync.trusted_proxies_in_force || "", disabled: !!S.sync.trusted_from_env });
  const cert = h("input", { id: "cert", value: st.tls_cert || "", placeholder: "/path/to/fullchain.pem" });
  const key = h("input", { id: "tlskey", value: st.tls_key || "", placeholder: "/path/to/privkey.pem" });
  const budget = h("p", { class: "note" });
  const out = h("div", {});
  function update() {
    const worst = Number(maxFiles.value) * (Number(maxUp.value) * MIB * 1.0003 + 70 * 1024);
    const over = S.free_bytes > 0 && worst > S.free_bytes;
    fill(budget, over
      ? banner("warn", "A full inbox could take " + fmtBytes(worst) + " but only " + fmtBytes(S.free_bytes) + " is free. Lower one of the limits.")
      : "A full inbox takes at most " + fmtBytes(worst) + "; " + fmtBytes(S.free_bytes) + " is free.");
  }
  for (const el of [maxUp, maxFiles]) el.addEventListener("input", update);
  update();
  const save = btn("Save and apply", "primary", () => act(save, async () => {
    const tlsOn = cert.value.trim() !== "";
    S.sync = await api("POST", "/api/settings", Object.assign({}, S.sync.settings, {
      tls_cert: cert.value.trim(), tls_key: key.value.trim(),
      ack_plain_http: tlsOn ? false : S.sync.settings.ack_plain_http,
      max_upload_bytes: Math.round(Number(maxUp.value) * MIB),
      max_inbox_files: Number(maxFiles.value),
      max_concurrent_uploads: Number(conc.value),
      max_inbox_age_days: S.sync.age_from_env ? st.max_inbox_age_days : Number(age.value),
      trusted_proxies: S.sync.trusted_from_env ? (st.trusted_proxies || "") : proxies.value.trim(),
    }));
    await refresh();
    if (S.sync.error) throw new Error(sentence(S.sync.error));
    toast("Saved");
  }, out));
  const lbl = (id, text, input) => h("label", { class: "field", for: id }, h("span", { class: "field-label" }, text), input);
  return h("div", {},
    h("div", { class: "row" }, lbl("maxup", "Largest file (MiB)", maxUp), lbl("maxfiles", "Files waiting at most", maxFiles), lbl("conc", "Uploads at once", conc)),
    budget,
    h("div", { class: "row" }, lbl("maxage", "Days a file may wait", age), lbl("proxies", "Trusted proxies (CIDRs)", proxies)),
    h("p", { class: "note" }, "A file nobody fetched is deleted after that many days (copies in server backups and snapshots last until those expire). " +
      "Trusted proxies are the tunnels or proxies in front of this server; only their forwarded client addresses count for the rate limits." +
      (S.sync.age_from_env || S.sync.trusted_from_env ? " Fields set on the server (NDESD_MAX_INBOX_AGE_DAYS, NDESD_TRUSTED_PROXIES) can't be changed here." : "")),
    S.sync.one_port ? null : h("div", { class: "row" }, lbl("cert", "HTTPS certificate file", cert), lbl("tlskey", "HTTPS key file", key)),
    S.sync.one_port ? null : h("p", { class: "note" }, "With a certificate the inbox speaks HTTPS itself. Leave both empty when a proxy handles HTTPS."),
    out, h("div", { class: "actions" }, h("span", { class: "grow" }), save));
}

// ---------------- boot ----------------

async function mainScreen() {
  [S, ifaces] = await Promise.all([api("GET", "/api/status"), api("GET", "/api/interfaces")]);
  if (!S.sync.setup_done) setupFlow(0);
  else dashboard();
}

async function boot() {
  clearInterval(poll);
  view = null;
  try {
    const st = await api("GET", "/api/state");
    if (st.setup_needed) claimScreen();
    else if (!st.authed) loginScreen();
    else await mainScreen();
  } catch (e) {
    fill(app, h("section", { class: "sticker card narrow" }, h("div", { class: "hero-title" }, aster("oops", 92), h("h2", {}, "Can't reach the server")),
      banner("bad", e.message), h("div", { class: "actions" }, btn("Try again", "primary", boot))));
  }
}

boot();
})();
