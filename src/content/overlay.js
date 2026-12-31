/* DhalGuard — warning UI (full-screen "block" overlay or top "warn" banner).
 * Rendered in a closed shadow root so the page cannot restyle or script it easily.
 * Text arrives already translated (src/shared/i18n.js): one language, English or Bangla.
 */
(function (root) {
  "use strict";
  const T = root.HamyraTheme;   // src/shared/theme.js — the one place colours are defined
  const CYAN = T.CYAN;

  const STYLE = `
    :host { all: initial; }
    .wrap { position: fixed; inset: 0; z-index: 2147483647; display: flex; align-items: center;
      justify-content: center; background: rgba(2, 6, 23, .86); font: 15px/1.5 system-ui, -apple-system,
      "Segoe UI", Roboto, "Noto Sans Bengali", sans-serif; color: #0f172a; }
    .card { max-width: 560px; margin: 16px; background: #fff; border-radius: 14px; overflow: hidden;
      box-shadow: 0 24px 64px rgba(0,0,0,.45); border-top: 6px solid var(--accent); }
    .head { display: flex; gap: 12px; align-items: center; padding: 18px 22px 6px; }
    .badge { width: 40px; height: 40px; border-radius: 10px; background: var(--accent); color: #fff;
      display: grid; place-items: center; font-weight: 700; font-size: 20px; flex: none; }
    .brand { font-size: 12px; letter-spacing: .08em; text-transform: uppercase; color: ${CYAN}; font-weight: 700; }
    h1 { font-size: 19px; margin: 2px 0 0; line-height: 1.3; }
    .body { padding: 6px 22px 4px; }
    .bn { font-size: 15px; margin: 8px 0; }
    .en { font-size: 13px; color: #475569; margin: 6px 0; }
    .why { font-size: 12px; color: #64748b; background: #f1f5f9; border-radius: 8px; padding: 8px 10px; margin: 10px 0 4px; }
    .actions { display: flex; flex-wrap: wrap; gap: 10px; padding: 14px 22px 20px; }
    button { font: inherit; border-radius: 9px; padding: 10px 16px; cursor: pointer; border: 1px solid transparent; }
    .primary { background: ${CYAN}; color: ${T.INK}; font-weight: 700; }
    .ghost { background: transparent; color: #64748b; border-color: #cbd5e1; font-size: 13px; }
    .banner { position: fixed; left: 0; right: 0; top: 0; z-index: 2147483647; display: flex; gap: 12px;
      align-items: center; padding: 10px 16px; background: #fff7ed; border-bottom: 3px solid var(--accent);
      font: 14px/1.4 system-ui, "Segoe UI", "Noto Sans Bengali", sans-serif; color: #0f172a;
      box-shadow: 0 6px 20px rgba(0,0,0,.18); }
    .banner .txt { flex: 1; }
    .banner button { padding: 6px 12px; font-size: 13px; }
    .link { background: none; border: 0; padding: 4px 0; color: #64748b; font-size: 12px; text-decoration: underline; }
    .banner .link { padding: 0 4px; }
  `;

  let current = null;

  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }

  function reportLink(r) {
    const a = el("button", "link", r.label);
    // isTrusted: a page script cannot click it for the user (the overlay sits in the page's DOM)
    a.addEventListener("click", async (e) => {
      if (!e.isTrusted) return;
      try { await r.onClick(); a.textContent = r.done; } catch (_) { a.textContent = r.failed || r.done; }
    });
    return a;
  }

  function close() {
    if (current) { current.remove(); current = null; }
  }

  /**
   * @param {{level:'block'|'warn', title:string, body:string, why?:string, lang?:string,
   *          primary:{label:string, onClick:Function}, secondary?:{label:string, onClick:Function},
   *          report?:{label:string, done:string, onClick:Function}}} o
   *   report: a small "Wrong warning? Copy a report" link (beta testers paste it to the team)
   */
  function show(o) {
    close();
    const host = document.createElement("hamyra-shield-alert");
    host.setAttribute("data-level", o.level);   // lets tests/UI know which kind is shown
    host.setAttribute("lang", o.lang || "en");
    const shadow = host.attachShadow({ mode: "closed" });
    const style = el("style"); style.textContent = STYLE; shadow.append(style);
    const accent = o.level === "block" ? T.DANGER : T.WARN;

    if (o.level === "block") {
      const wrap = el("div", "wrap"); wrap.style.setProperty("--accent", accent);
      wrap.setAttribute("role", "alertdialog"); wrap.setAttribute("aria-modal", "true");
      const card = el("div", "card");
      const head = el("div", "head");
      head.append(el("div", "badge", "!"));
      const ht = el("div"); ht.append(el("div", "brand", "DhalGuard"), el("h1", null, o.title));
      head.append(ht);
      const body = el("div", "body");
      body.append(el("p", "bn", o.body));
      if (o.why) body.append(el("div", "why", o.why));
      const actions = el("div", "actions");
      const p = el("button", "primary", o.primary.label);
      p.addEventListener("click", () => { close(); o.primary.onClick && o.primary.onClick(); });
      actions.append(p);
      if (o.secondary) {
        const s = el("button", "ghost", o.secondary.label);
        s.addEventListener("click", () => { close(); o.secondary.onClick && o.secondary.onClick(); });
        actions.append(s);
      }
      if (o.report) actions.append(reportLink(o.report));
      card.append(head, body, actions);
      wrap.append(card);
      shadow.append(wrap);
      setTimeout(() => p.focus(), 0);
    } else {
      const bar = el("div", "banner"); bar.style.setProperty("--accent", accent);
      bar.setAttribute("role", "alert");
      const txt = el("div", "txt");
      const strong = el("strong", null, "DhalGuard: " + o.title + " — ");
      txt.append(strong, document.createTextNode(o.body));
      const b = el("button", "ghost", o.primary.label);
      b.addEventListener("click", () => { close(); o.primary.onClick && o.primary.onClick(); });
      bar.append(txt, ...(o.report ? [reportLink(o.report)] : []), b);
      shadow.append(bar);
    }
    (document.documentElement || document).appendChild(host);
    current = host;
    return host;
  }

  // Small corner note for low-stakes blocks (pop-up ad tabs): never covers the page, never
  // replaces a warning, hides itself. One at a time; a new one updates the text.
  const TOAST_STYLE = `
    :host { all: initial; }
    .toast { position: fixed; right: 16px; bottom: 16px; z-index: 2147483647; max-width: 360px;
      display: flex; gap: 10px; align-items: center; padding: 10px 12px; border-radius: 10px;
      background: #0f172a; color: #f8fafc; border-left: 4px solid ${CYAN};
      font: 13px/1.4 system-ui, -apple-system, "Segoe UI", "Noto Sans Bengali", sans-serif;
      box-shadow: 0 10px 30px rgba(0,0,0,.35); }
    .txt { flex: 1; }
    b { color: ${CYAN}; }
    button { font: inherit; font-size: 12px; background: transparent; color: #cbd5e1; border: 1px solid #475569;
      border-radius: 7px; padding: 5px 9px; cursor: pointer; }
    .x { border: 0; font-size: 16px; padding: 0 4px; }
  `;
  let toastHost = null, toastTimer = null, toastText = null;
  function toast(o) {
    clearTimeout(toastTimer);
    if (!toastHost || !toastHost.isConnected) {
      toastHost = document.createElement("hamyra-shield-toast");
      const sh = toastHost.attachShadow({ mode: "closed" });
      const st = el("style"); st.textContent = TOAST_STYLE; sh.append(st);
      const box = el("div", "toast"); box.setAttribute("role", "status");
      const txt = el("div", "txt"); txt.append(el("b", null, "DhalGuard: "));
      toastText = document.createTextNode("");
      txt.append(toastText);
      box.append(txt);
      if (o.action) {
        const b = el("button", null, o.action.label);
        b.addEventListener("click", () => { toastHost.remove(); o.action.onClick && o.action.onClick(); });
        box.append(b);
      }
      const x = el("button", "x", "×"); x.setAttribute("aria-label", "Close");
      x.addEventListener("click", () => toastHost.remove());
      box.append(x);
      sh.append(box);
      (document.documentElement || document).appendChild(toastHost);
    }
    toastHost.setAttribute("lang", o.lang || "en");
    toastText.textContent = o.text;
    toastTimer = setTimeout(() => { if (toastHost) toastHost.remove(); }, 7000);
    return toastHost;
  }

  root.HamyraOverlay = { show, close, toast, CYAN };
})(globalThis);
