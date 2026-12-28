// Builds per-browser copies of the extension:
//   dist/chrome/   manifest with background.service_worker only (Chrome, Edge, Brave)
//   dist/firefox/  manifest with background.scripts only (Firefox has no MV3 service worker)
// The source folder itself is the Chrome build, so `Load unpacked` on clients/extension works
// with no warning. Load dist/firefox/manifest.json in Firefox.
//   npm run build
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const manifest = JSON.parse(fs.readFileSync(path.join(root, "manifest.json"), "utf8"));

/** Scripts the Chrome worker pulls in with importScripts, in order, then the worker itself.
 *  Firefox needs the same list as background.scripts. */
export function firefoxBackgroundScripts() {
  const bg = fs.readFileSync(path.join(root, manifest.background.service_worker), "utf8");
  const m = /importScripts\(([^)]*)\)/.exec(bg);
  const base = path.posix.dirname(manifest.background.service_worker);
  const imported = m ? m[1].match(/"[^"]+"/g).map((s) => path.posix.join(base, s.slice(1, -1))) : [];
  return [...imported, manifest.background.service_worker];
}

export function firefoxManifest() {
  const m = structuredClone(manifest);
  m.background = { scripts: firefoxBackgroundScripts() };
  delete m.minimum_chrome_version;
  return m;
}

export function chromeManifest() {
  const m = structuredClone(manifest);
  delete m.browser_specific_settings;
  return m;
}

const SHIP = ["src", "icons", "_locales", "manifest.json"];

function build(name, man) {
  const out = path.join(root, "dist", name);
  fs.rmSync(out, { recursive: true, force: true });
  fs.mkdirSync(out, { recursive: true });
  for (const p of SHIP.filter((p) => p !== "manifest.json")) {
    fs.cpSync(path.join(root, p), path.join(out, p), { recursive: true, filter: (s) => !s.endsWith(".svg") });
  }
  fs.writeFileSync(path.join(out, "manifest.json"), JSON.stringify(man, null, 2) + "\n");
  console.log(`built dist/${name}`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  build("chrome", chromeManifest());
  build("firefox", firefoxManifest());
}
