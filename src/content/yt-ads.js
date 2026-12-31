/* DhalGuard — YouTube ad removal. Runs in the page's own JS world on youtube.com, registered by
 * the background only while settings.ytads is on (src/blocklist/adhide.js).
 *
 * YouTube serves ads from the same hosts as the videos, so they cannot be blocked by address.
 * Instead, the ad entries are removed from the player data before the player reads it:
 *   - the first page load (window.ytInitialPlayerResponse),
 *   - later videos (fetch / XHR responses of /youtubei/v1/player and /next),
 *   - anything parsed with JSON.parse that carries the same keys.
 *   - player requests are sent as YouTube's own ad player sends them (JSON.stringify:
 *     clientScreen "WATCH" -> "ADUNIT", player requests only), so the answer has no ad breaks.
 * Fallback: if an ad still starts, it is muted and skipped. Banner / feed slots are hidden by
 * yt-ads.css. Nothing is sent anywhere.
 *
 * Honest limits: YouTube changes often, so some ads can get through until we update. If YouTube
 * stitches an ad into the video stream itself, it can only be skipped, not removed.
 */
(function (root) {
  "use strict";
  // Data, not code: the keys YouTube uses for ads in its player data.
  const PRUNE = ["adPlacements", "adSlots", "playerAds", "adBreakHeartbeatParams"];
  const URL_RE = /\/youtubei\/v1\/(player|next|reel\/reel_item_watch|get_watch)|\/get_video_info/;
  const HINT_RE = /"(adPlacements|adSlots|playerAds)"/;

  /** Pure: remove ad keys from a player response (top level, .playerResponse, .response, arrays).
   *  Returns true when something was removed. */
  function prune(obj) {
    let hit = false;
    const visit = (x, depth) => {
      if (!x || typeof x !== "object" || depth > 4) return;
      if (Array.isArray(x)) { for (const e of x) visit(e, depth + 1); return; }
      for (const k of PRUNE) if (Object.prototype.hasOwnProperty.call(x, k)) { delete x[k]; hit = true; }
      for (const k of ["playerResponse", "response", "playerConfig"]) if (x[k] && typeof x[k] === "object") visit(x[k], depth + 1);
    };
    visit(obj, 0);
    return hit;
  }

  if (typeof module !== "undefined" && module.exports) { module.exports = { prune, PRUNE, URL_RE }; return; }
  const w = root;
  if (w.__dhalguardYt) return;
  Object.defineProperty(w, "__dhalguardYt", { value: true });

  // 1. JSON.parse
  const parse = JSON.parse;
  try {
    JSON.parse = new Proxy(parse, {
      apply(t, self, args) {
        const r = Reflect.apply(t, self, args);
        try { if (r && typeof r === "object" && (r.adPlacements || r.playerAds || r.adSlots || r.playerResponse)) prune(r); } catch { /* keep page working */ }
        return r;
      },
    });
  } catch { /* keep page working */ }

  // 1b. Player requests: YouTube marks the screen asking for the video. Asked as "ADUNIT" (its own
  // ad player's screen) the answer carries no ad breaks, so the player has nothing to wait for;
  // a removed break is what leaves the video black at 0:00 with "Experiencing interruptions?".
  // Only a JSON body that holds a player request (contentPlaybackContext) is changed.
  const stringify = JSON.stringify;
  try {
    JSON.stringify = new Proxy(stringify, {
      apply(t, self, args) {
        const r = Reflect.apply(t, self, args);
        try {
          if (typeof r === "string" && r.includes('"contentPlaybackContext"') && r.includes('"clientScreen":"WATCH"')) {
            return r.replace('"clientScreen":"WATCH"', '"clientScreen":"ADUNIT"');
          }
        } catch { /* keep page working */ }
        return r;
      },
    });
  } catch { /* keep page working */ }

  // 2. First page load: `var ytInitialPlayerResponse = {...}` assigns through this setter.
  for (const name of ["ytInitialPlayerResponse"]) {
    let v;
    try {
      Object.defineProperty(w, name, {
        configurable: true, enumerable: true,
        get: () => v,
        set: (x) => { try { prune(x); } catch { /* keep page working */ } v = x; },
      });
    } catch { /* already defined */ }
  }

  // 3. Later videos: fetch
  const urlOf = (a) => { try { return typeof a === "string" ? a : (a && a.url) || String(a); } catch { return ""; } };
  const origFetch = w.fetch;
  if (typeof origFetch === "function") {
    w.fetch = new Proxy(origFetch, {
      apply(t, self, args) {
        const p = Reflect.apply(t, self, args);
        if (!URL_RE.test(urlOf(args[0]))) return p;
        return p.then(async (res) => {
          try {
            if (!/json/i.test(res.headers.get("content-type") || "")) return res;
            const text = await res.clone().text();
            if (!HINT_RE.test(text)) return res;
            const obj = parse(text);
            if (!prune(obj)) return res;
            const out = new Response(JSON.stringify(obj), { status: res.status, statusText: res.statusText, headers: res.headers });
            Object.defineProperty(out, "url", { value: res.url });
            return out;
          } catch { return res; }
        });
      },
    });
  }

  // 3b. Later videos: XHR
  const X = w.XMLHttpRequest && w.XMLHttpRequest.prototype;
  if (X) {
    const open = X.open;
    X.open = function (method, url) { try { this.__dgUrl = String(url); } catch { /* ignore */ } return open.apply(this, arguments); };
    for (const prop of ["responseText", "response"]) {
      const d = Object.getOwnPropertyDescriptor(X, prop);
      if (!d || !d.get) continue;
      Object.defineProperty(X, prop, {
        configurable: true, enumerable: d.enumerable,
        get() {
          const r = d.get.call(this);
          if (this.readyState !== 4 || !URL_RE.test(this.__dgUrl || "")) return r;
          try {
            if (typeof r === "string") {
              if (!HINT_RE.test(r)) return r;
              if (this.__dgText === undefined) { const o = parse(r); this.__dgText = prune(o) ? JSON.stringify(o) : r; }
              return this.__dgText;
            }
            if (r && typeof r === "object" && !(r instanceof ArrayBuffer) && !(typeof Blob !== "undefined" && r instanceof Blob)) prune(r);
          } catch { /* keep page working */ }
          return r;
        },
      });
    }
  }

  // 4. Fallback: an ad that still plays is muted and skipped.
  const SKIP = ".ytp-skip-ad-button, .ytp-ad-skip-button, .ytp-ad-skip-button-modern, .ytp-ad-skip-button-slot button";
  function tick() {
    const player = document.querySelector("#movie_player, .html5-video-player");
    if (!player) return;
    const v = player.querySelector("video");
    const ad = player.classList.contains("ad-showing") || player.classList.contains("ad-interrupting");
    if (ad) {
      const btn = document.querySelector(SKIP);
      if (btn) btn.click();
      if (v) {
        if (!v.__dgAd) v.__dgAd = { muted: v.muted };
        v.muted = true;
        if (isFinite(v.duration) && v.duration > 0 && v.currentTime < v.duration - 0.25) v.currentTime = v.duration - 0.1;
      }
    } else if (v && v.__dgAd) {
      v.muted = v.__dgAd.muted;
      delete v.__dgAd;
    }
  }
  setInterval(tick, 300);

  // 5. YouTube's "Experiencing interruptions?" toast (shown when it notices ads are missing).
  // Only that toast is hidden; other toasts ("Saved to Watch later" ...) stay.
  // English text only for now: other languages are added when we see their exact wording.
  const NAG_RE = /experiencing interruptions/i;
  const TOAST = "tp-yt-paper-toast, yt-notification-action-renderer, ytd-popup-container yt-snackbar, yt-snackbar-container > *";
  // YouTube reuses one toast element for every message, so it is shown again once the text changes.
  function hideNag(root) {
    for (const el of root.querySelectorAll ? root.querySelectorAll(TOAST) : []) {
      if (NAG_RE.test(el.textContent || "")) {
        if (!el.hasAttribute("data-dg-nag")) { el.setAttribute("data-dg-nag", ""); el.style.setProperty("display", "none", "important"); unstick(); }
      } else if (el.hasAttribute("data-dg-nag")) {
        el.removeAttribute("data-dg-nag");
        el.style.removeProperty("display");
      }
    }
  }
  // Only when the video sits at the very start and has not been paused by the user since it loaded.
  function unstick() {
    const v = document.querySelector("#movie_player video, .html5-video-player video");
    if (!v || v.__dgUserPaused || v.currentTime > 1) return;
    try { const p = v.play(); if (p && p.catch) p.catch(() => {}); } catch { /* ignore */ }
  }
  document.addEventListener("pause", (e) => { if (e.target && e.target.tagName === "VIDEO" && e.isTrusted && navigator.userActivation && navigator.userActivation.isActive) e.target.__dgUserPaused = true; }, true);
  let nagTimer = 0;
  const nagObserver = new MutationObserver(() => { if (!nagTimer) nagTimer = setTimeout(() => { nagTimer = 0; hideNag(document); }, 250); });
  const watchNag = () => nagObserver.observe(document.documentElement, { childList: true, subtree: true, characterData: true });
  if (document.documentElement) watchNag(); else document.addEventListener("readystatechange", watchNag, { once: true });
})(typeof globalThis !== "undefined" ? globalThis : this);
