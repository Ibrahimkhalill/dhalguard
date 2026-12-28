// Packages the beta for testers: dist/dhalguard-<version>-chrome.zip (Chrome, Edge, Brave:
// unzip, then "Load unpacked") and dist/dhalguard-<version>-firefox.zip (Firefox: "Load
// Temporary Add-on", or upload to addons.mozilla.org for signing). Each zip has manifest.json at
// its root, a SHA-256 file next to it so testers can check they got the team's file.
//   npm run package
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
execFileSync(process.execPath, [path.join(root, "tools/build.mjs")], { stdio: "inherit" });
const { version } = JSON.parse(fs.readFileSync(path.join(root, "manifest.json"), "utf8"));
// bsdtar writes zip (Windows ships it as System32\tar.exe); elsewhere use zip(1)
const tar = process.platform === "win32" ? path.join(process.env.SystemRoot || "C:/Windows", "System32", "tar.exe") : null;
const sums = [];
for (const name of ["chrome", "firefox"]) {
  const dir = path.join(root, "dist", name);
  const zip = path.join(root, "dist", `dhalguard-${version}-${name}.zip`);
  fs.rmSync(zip, { force: true });
  for (const doc of ["BETA-TESTERS.md", "PRIVACY-REVIEW.md"]) fs.copyFileSync(path.join(root, doc), path.join(dir, doc));   // the guide points to them "in the zip"
  // list top-level entries instead of "." so paths are "manifest.json", not "./manifest.json"
  // (store uploaders such as Edge Partner Center expect manifest.json at the zip root, unprefixed)
  if (tar) execFileSync(tar, ["-a", "-c", "-f", zip, "-C", dir, ...fs.readdirSync(dir)]);
  else execFileSync("zip", ["-qr", zip, "."], { cwd: dir });
  const sha = crypto.createHash("sha256").update(fs.readFileSync(zip)).digest("hex");
  sums.push(`${sha}  ${path.basename(zip)}`);
  console.log(`packaged ${path.relative(root, zip)} (${(fs.statSync(zip).size / 1048576).toFixed(1)} MB) sha256 ${sha.slice(0, 16)}…`);
}
fs.writeFileSync(path.join(root, "dist", `dhalguard-${version}-SHA256SUMS.txt`), sums.join("\n") + "\n");
