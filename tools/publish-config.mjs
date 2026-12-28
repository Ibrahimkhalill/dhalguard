// Builds the signed remote config (src/shared/config.js) that carries dangerous sites found AFTER a
// release, so installed extensions block them within a day instead of waiting for the next version.
// Run on the update server after a fresh blocklist build, then serve dist/intel/ over HTTPS.
//
//   node tools/gen-blocklist.mjs --in <feed-export-dir> --top top-1m.csv --out /tmp/fresh   (same screening as a release)
//   node tools/publish-config.mjs --new /tmp/fresh --key /path/signing.key [--extra extra.json] [--out dist/intel]
//
// Output: config.json  { schema: 1, version: <ISO time>, blocklist: { base, add, remove }, ...extra }
//         config.json.sig  (raw 64-byte Ed25519 signature over the exact bytes of config.json)
// `base` is the version of the list shipped in THIS source tree (src/blocklist/meta.json): the change
// only applies to extensions that carry that exact list. --extra merges intel / disabledRules /
// brandsAdd (verified by hand) into the same signed file. Prints the public key that config.js
// PUBLIC_KEY must hold (base64 of the raw 32 bytes).
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const args = process.argv.slice(2);
const opt = (k, d) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : d; };
const read = (f) => fs.readFileSync(f, "utf8").split(/\r?\n/).map((l) => l.trim().toLowerCase()).filter((l) => l && !l.startsWith("#"));

export function buildConfig({ baseVersion, base, fresh, extra = {}, version = new Date().toISOString() }) {
  const b = new Set(base), f = new Set(fresh);
  const add = fresh.filter((d) => !b.has(d)).sort();
  const remove = base.filter((d) => !f.has(d)).sort();
  return { schema: 1, version, ...extra, blocklist: { base: baseVersion, add, remove } };
}
export function signBytes(bytes, privateKeyPem) { return crypto.sign(null, bytes, privateKeyPem); }
export function rawPublicKeyB64(privateKeyPem) {
  const der = crypto.createPublicKey(privateKeyPem).export({ type: "spki", format: "der" });
  return Buffer.from(der.subarray(der.length - 32)).toString("base64");
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const freshDir = opt("--new", null), keyFile = opt("--key", null);
  if (!freshDir) { console.error("--new DIR (a gen-blocklist --out build) is required"); process.exit(2); }
  const baseDir = path.resolve(root, opt("--base", "src/blocklist"));
  const meta = JSON.parse(fs.readFileSync(path.join(baseDir, "meta.json"), "utf8"));
  const extra = opt("--extra", null) ? JSON.parse(fs.readFileSync(opt("--extra"), "utf8")) : {};
  delete extra.schema; delete extra.version; delete extra.blocklist;
  const cfg = buildConfig({ baseVersion: meta.version, base: read(path.join(baseDir, "domains.txt")), fresh: read(path.join(freshDir, "domains.txt")), extra });
  const outDir = path.resolve(root, opt("--out", "dist/intel"));
  fs.mkdirSync(outDir, { recursive: true });
  const body = Buffer.from(JSON.stringify(cfg));
  fs.writeFileSync(path.join(outDir, "config.json"), body);
  const sigFile = path.join(outDir, "config.json.sig");
  fs.rmSync(sigFile, { force: true });   // never leave the previous signature next to a new body
  if (keyFile) {
    const pem = fs.readFileSync(keyFile, "utf8");
    fs.writeFileSync(sigFile, signBytes(body, pem));
    console.log(`signed. config.js PUBLIC_KEY = "${rawPublicKeyB64(pem)}"`);
  } else console.log("NOT signed (no --key): extensions will refuse it");
  console.log(`config ${cfg.version}: base ${meta.version}, +${cfg.blocklist.add.length} / -${cfg.blocklist.remove.length} domains, ${(body.length / 1024).toFixed(0)} KB`);
}
