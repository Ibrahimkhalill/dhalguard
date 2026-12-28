/* DhalGuard — page features for the on-device phishing model (ML1).
 *
 * The SAME code runs in three places, so training and use can never drift apart:
 *   - content.js: summarize(document, location.href) on the live page, then vector() and score()
 *   - benchmark/ml/extract.mjs: summarize() on stored PhreshPhish HTML (DOMParser in Chromium) for training
 *   - unit tests: vector() on hand-made summaries
 *
 * Text comes from textContent with script/style/noscript/template removed (no layout needed, so a
 * parsed document and the live page give the same answer). Nothing here leaves the device.
 *
 * vector() returns a sparse vector: { idx: [...], val: [...] } over DIM hashed slots
 *   - ~45 numeric features (URL shape, forms, inputs, links, page size), each in its own slot
 *   - hashed tokens: URL host/path pieces, title words, input labels/names, visible-text words
 * score() = logistic regression: sigmoid(bias + sum(w[i] * v)).
 */
(function (root) {
  "use strict";
  const DIM = 1 << 15;
  const MAX_TEXT = 6000;

  // FNV-1a 32-bit
  function hash(s) {
    let h = 0x811c9dc5;
    for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193); }
    return h >>> 0;
  }

  const SECRET_RE = /pass|pwd|pin\b|otp|cvv|cvc|card.?(no|num)|ccnum|seed|phrase|mnemonic|private.?key|secret|ssn|security.?code|account.?(no|num)/i;
  const SKIP = "script, style, noscript, template, svg";

  function textOf(el) {
    if (!el) return "";
    const clone = el.cloneNode(true);
    for (const x of clone.querySelectorAll(SKIP)) x.remove();
    return (clone.textContent || "").replace(/\s+/g, " ").trim();
  }

  /** DOM -> plain summary (all strings and numbers). `doc` may be a parsed document. */
  function summarize(doc, href) {
    let u;
    try { u = new URL(href); } catch (_) { u = new URL("http://invalid.invalid/"); }
    const host = u.hostname.toLowerCase();
    const inputs = [...doc.querySelectorAll("input, textarea, select")];
    const labelOf = (i) => {
      const id = i.getAttribute("id");
      const l = id ? doc.querySelector(`label[for="${CSS && CSS.escape ? CSS.escape(id) : id}"]`) : null;
      return [i.getAttribute("name"), i.getAttribute("placeholder"), i.getAttribute("aria-label"), i.getAttribute("autocomplete"), l && l.textContent]
        .filter(Boolean).join(" ").slice(0, 120);
    };
    const visible = inputs.filter((i) => (i.getAttribute("type") || "").toLowerCase() !== "hidden");
    const forms = [...doc.querySelectorAll("form")].map((f) => {
      let action = "";
      try { action = f.getAttribute("action") ? new URL(f.getAttribute("action"), u).href : ""; } catch (_) { action = "bad"; }
      return { action, method: (f.getAttribute("method") || "get").toLowerCase() };
    });
    let ext = 0, same = 0, empty = 0, total = 0;
    for (const a of doc.querySelectorAll("a")) {
      total++;
      const h = (a.getAttribute("href") || "").trim();
      if (!h || h === "#" || h.startsWith("#") || /^javascript:/i.test(h)) { empty++; continue; }
      try { const x = new URL(h, u); if (x.hostname === host) same++; else ext++; } catch (_) { empty++; }
    }
    const scripts = [...doc.querySelectorAll("script")];
    const extScripts = scripts.filter((s) => { const src = s.getAttribute("src"); if (!src) return false; try { return new URL(src, u).hostname !== host; } catch (_) { return false; } }).length;
    const body = doc.body || doc.documentElement;
    return {
      url: u.href.slice(0, 500), host, path: (u.pathname + u.search).slice(0, 300), protocol: u.protocol,
      title: (doc.title || "").slice(0, 200),
      text: textOf(body).slice(0, MAX_TEXT),
      fields: visible.map((i) => ({ type: (i.getAttribute("type") || i.tagName).toLowerCase().slice(0, 20), label: labelOf(i) })).slice(0, 40),
      hidden: inputs.length - visible.length,
      forms: forms.slice(0, 10),
      links: { total, ext, same, empty },
      scripts: scripts.length, extScripts,
      iframes: doc.querySelectorAll("iframe").length,
      images: doc.querySelectorAll("img").length,
      htmlLen: (doc.documentElement && doc.documentElement.outerHTML.length) || 0,
    };
  }

  /** Does the page ask for a secret? (ML1 only runs on such pages.) */
  function asksSecret(s) {
    return (s.fields || []).some((f) => f.type === "password" || SECRET_RE.test(f.label)) ||
      /(recovery|seed|secret)\s+phrase|private key|connect (your )?wallet|\b(12|24)[- ]word/i.test(s.text || "");
  }

  const words = (t, max) => (String(t || "").toLowerCase().match(/[\p{L}\p{N}]{2,24}/gu) || []).slice(0, max);
  const ent = (s) => { const c = {}; for (const ch of s) c[ch] = (c[ch] || 0) + 1; let e = 0; for (const k in c) { const p = c[k] / s.length; e -= p * Math.log2(p); } return e; };

  /** Summary -> sparse vector. `reg` (optional) gives the registrable domain (detect.js). */
  function vector(s, reg) {
    const m = new Map();
    const put = (key, v = 1) => { const i = hash(key) % DIM; m.set(i, (m.get(i) || 0) + v); };
    const num = (name, v) => put("#" + name, v);
    const host = s.host || "", labels = host.split(".");
    const regd = reg ? reg(host) : labels.slice(-2).join(".");
    const sub = host.length > regd.length ? host.slice(0, host.length - regd.length - 1) : "";
    const log1 = (x) => Math.log1p(Math.max(0, x || 0));
    // URL shape
    num("hostLen", log1(host.length)); num("subLen", log1(sub.length)); num("labels", Math.min(labels.length, 8) / 8);
    num("hyphens", log1((host.match(/-/g) || []).length)); num("digits", log1((host.match(/\d/g) || []).length));
    num("pathLen", log1((s.path || "").length)); num("urlLen", log1((s.url || "").length));
    num("ip", /^\d+\.\d+\.\d+\.\d+$|^\[/.test(host) ? 1 : 0); num("puny", host.includes("xn--") ? 1 : 0);
    num("https", s.protocol === "https:" ? 1 : 0); num("at", (s.url || "").includes("@") ? 1 : 0);
    num("entropy", host ? ent(host.replace(/\./g, "")) / 5 : 0);
    put("tld:" + labels[labels.length - 1]);
    put("reg:" + regd.split(".").slice(1).join("."));   // e.g. "pages.dev", "com"
    for (const w of words(sub.replace(/[-_.]/g, " "), 12)) put("sub:" + w);
    for (const w of words(regd.split(".")[0].replace(/[-_]/g, " "), 6)) put("dom:" + w);
    for (const w of words((s.path || "").replace(/[/_.?=&-]/g, " "), 20)) put("path:" + w);
    // forms and fields
    const f = s.fields || [];
    const pw = f.filter((x) => x.type === "password").length;
    num("fields", log1(f.length)); num("pw", Math.min(pw, 3)); num("hidden", log1(s.hidden));
    num("secretFields", Math.min(f.filter((x) => SECRET_RE.test(x.label)).length, 5));
    num("emailField", f.some((x) => x.type === "email" || /mail|user|login|phone|mobile/i.test(x.label)) ? 1 : 0);
    for (const x of f) { put("ftype:" + x.type); for (const w of words(x.label, 6)) put("flab:" + w); }
    const forms = s.forms || [];
    num("forms", log1(forms.length));
    for (const fo of forms) {
      let ah = "";
      try { ah = fo.action ? new URL(fo.action).hostname : ""; } catch (_) { ah = "bad"; }
      put("fact:" + (!fo.action ? "empty" : ah === host ? "same" : ah === "bad" ? "bad" : "ext"));
      if (/\.php(\?|$)/i.test(fo.action)) put("fact:php");
      if (/telegram|discord|formspree|formsubmit|getform|webhook/i.test(fo.action)) put("fact:relay");
      put("fmeth:" + fo.method);
    }
    // links and page
    const L = s.links || { total: 0, ext: 0, same: 0, empty: 0 };
    num("links", log1(L.total)); num("extRatio", L.total ? L.ext / L.total : 0); num("emptyRatio", L.total ? L.empty / L.total : 0);
    num("sameRatio", L.total ? L.same / L.total : 0); num("noLinks", L.total === 0 ? 1 : 0);
    num("scripts", log1(s.scripts)); num("extScripts", log1(s.extScripts)); num("iframes", log1(s.iframes)); num("images", log1(s.images));
    num("html", log1(s.htmlLen) / 14); num("textLen", log1((s.text || "").length) / 9);
    // words
    for (const w of words(s.title, 20)) put("t:" + w);
    for (const w of new Set(words(s.text, 400))) put("w:" + w);
    // the title / text names something that is NOT in the host (brand-host mismatch, weak)
    const tw = words(s.title, 8).filter((w) => w.length >= 4);
    num("titleInHost", tw.some((w) => host.includes(w)) ? 1 : 0);
    put("bias-free", 0);
    return { idx: [...m.keys()], val: [...m.values()] };
  }

  /** model = { dim, bias, w: number[] (dense), threshold } -> probability 0..1 */
  function score(vec, model) {
    if (!model || model.dim !== DIM) return 0;
    let z = model.bias || 0;
    for (let k = 0; k < vec.idx.length; k++) z += (model.w[vec.idx[k]] || 0) * vec.val[k];
    return 1 / (1 + Math.exp(-z));
  }

  const mod = { DIM, hash, summarize, asksSecret, vector, score };
  if (typeof module !== "undefined" && module.exports) module.exports = mod;
  else root.HamyraFeatures = mod;
})(typeof globalThis !== "undefined" ? globalThis : this);
