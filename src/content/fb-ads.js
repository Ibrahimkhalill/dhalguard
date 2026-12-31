/* DhalGuard — Facebook sponsored posts. Runs on facebook.com (isolated world), registered by the
 * background only while settings.fbads is on (src/blocklist/adhide.js).
 *
 * Facebook hides the "Sponsored" label from simple text matching: the word is split into pieces,
 * mixed with hidden decoy letters, drawn in SVG, or given through aria-labelledby. So each feed
 * post is checked for several independent marks of an ad:
 *   - a link to Facebook's "about this ad" page (/ads/about),
 *   - an aria-label / aria-labelledby that says exactly "Sponsored",
 *   - SVG text that says exactly "Sponsored",
 *   - the VISIBLE letters of a short label (hidden decoys skipped) that spell exactly "Sponsored".
 * A post is hidden only on an exact match of the whole label, so a friend's post that merely
 * contains the word is never touched. Nothing is sent anywhere.
 */
(function (root) {
  "use strict";
  // Data, not code. Exact label in each language we have seen; more are added when confirmed.
  const LABELS = ["sponsored", "স্পনসর্ড", "স্পন্সর্ড", "sponsorisé", "gesponsert", "patrocinado", "patrocinada", "sponsorizzato", "реклама", "مُموَّل", "प्रायोजित"];

  /** Pure: normalise a label for exact comparison (case, spaces, invisible characters). */
  function norm(s) {
    return String(s || "").normalize("NFC").replace(/[\u200b-\u200f\u2060\ufeff\u00ad]/g, "").replace(/\s+/g, " ").trim().toLowerCase();
  }
  const isLabel = (s) => { const n = norm(s); return n.length > 0 && n.length <= 24 && LABELS.includes(n); };

  if (typeof module !== "undefined" && module.exports) { module.exports = { norm, isLabel, LABELS }; return; }
  if (root.__dhalguardFb) return;
  Object.defineProperty(root, "__dhalguardFb", { value: true });

  /** Visible letters of an element, skipping hidden decoys (display:none, zero size, off-screen,
   *  transparent). Short elements only: a label is a few characters. */
  function visibleText(el) {
    let out = "";
    const walk = (n, depth) => {
      if (depth > 6 || out.length > 40) return;
      for (const c of n.childNodes) {
        if (c.nodeType === 3) { out += c.nodeValue; continue; }
        if (c.nodeType !== 1) continue;
        const cs = getComputedStyle(c);
        if (cs.display === "none" || cs.visibility === "hidden" || cs.opacity === "0" || parseFloat(cs.fontSize) === 0) continue;
        if (cs.position === "absolute" || cs.position === "fixed") {
          const r = c.getBoundingClientRect();
          if (r.width < 1 || r.height < 1 || r.bottom < -1000 || r.right < -1000) continue;
        }
        walk(c, depth + 1);
      }
    };
    walk(el, 0);
    return out;
  }

  function svgSaysSponsored(post) {
    for (const t of post.querySelectorAll("svg text")) if (isLabel(t.textContent)) return true;
    for (const u of post.querySelectorAll("svg use")) {
      const ref = u.getAttribute("href") || u.getAttribute("xlink:href") || "";
      if (ref.startsWith("#")) { const t = document.getElementById(ref.slice(1)); if (t && isLabel(t.textContent)) return true; }
    }
    return false;
  }

  /** Is this feed post an ad? */
  function isSponsored(post) {
    if (post.querySelector('a[href*="/ads/about"], a[href^="/ads/about"]')) return true;
    for (const el of post.querySelectorAll("[aria-label]")) if (isLabel(el.getAttribute("aria-label"))) return true;
    for (const el of post.querySelectorAll("[aria-labelledby]")) {
      for (const id of (el.getAttribute("aria-labelledby") || "").split(/\s+/)) {
        const t = id && document.getElementById(id);
        if (t && isLabel(t.textContent)) return true;
      }
    }
    if (svgSaysSponsored(post)) return true;
    // The label sits in the post header, next to the page name: check short links / spans there.
    const heads = post.querySelectorAll('h4 ~ div a, h4 ~ div span, a[role="link"][href="#"], span[dir="auto"] > span, a[aria-labelledby]');
    let checked = 0;
    for (const el of heads) {
      if (++checked > 60) break;
      const raw = el.textContent || "";
      if (raw.length > 120) continue;
      if (isLabel(visibleText(el))) return true;
    }
    return false;
  }

  const POSTS = 'div[role="feed"] > div, div[aria-posinset], div[data-pagelet^="FeedUnit"], div[role="article"][aria-describedby]';
  const DONE = "data-dg-fb";

  function scan() {
    for (const post of document.querySelectorAll(POSTS)) {
      if (post.getAttribute(DONE) === "ad") continue;
      if (post.closest(`[${DONE}="ad"]`)) continue;
      if (isSponsored(post)) {
        post.setAttribute(DONE, "ad");
        post.style.setProperty("display", "none", "important");
      }
    }
    // Right column "Sponsored" block
    for (const box of document.querySelectorAll('[data-pagelet="RightRail"] div:has(> a[href*="/ads/about"]), [role="complementary"] div:has(> span a[href*="/ads/about"])')) {
      const sec = box.closest('[data-pagelet="RightRail"] > div > div, [role="complementary"] > div > div') || box;
      if (sec.getAttribute(DONE) !== "ad") { sec.setAttribute(DONE, "ad"); sec.style.setProperty("display", "none", "important"); }
    }
  }

  let timer = 0;
  const later = () => { if (!timer) timer = setTimeout(() => { timer = 0; try { scan(); } catch { /* keep page working */ } }, 300); };
  const start = () => {
    later();
    new MutationObserver(later).observe(document.documentElement, { childList: true, subtree: true });
  };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start, { once: true });
  else start();
})(typeof globalThis !== "undefined" ? globalThis : this);
