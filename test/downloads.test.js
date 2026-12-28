/* Risky-download check (src/shared/downloads.js). */
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { downloadVerdict: dv } = require("../src/shared/downloads.js");

const r = (o) => { const v = dv(o); return v ? `${v.level}:${v.reason}` : null; };

test("ordinary downloads are not flagged (no warning fatigue)", () => {
  for (const [filename, url] of [
    ["ChromeSetup.exe", "https://dl.google.com/chrome/install/ChromeSetup.exe"],
    ["vlc-3.0.21-win64.exe", "https://get.videolan.org/vlc/3.0.21/win64/vlc-3.0.21-win64.exe"],
    ["python-3.13.1-amd64.exe", "https://www.python.org/ftp/python/3.13.1/python-3.13.1-amd64.exe"],
    ["Statement_Dec_2026.pdf", "https://ibanking.example-bank.com.bd/statement.pdf"],
    ["photos.zip", "https://drive.usercontent.google.com/download?id=x"],
    ["report.v2.final.docx", "https://example.com/report.v2.final.docx"],
    ["node-v22.12.0-x64.msi", "https://nodejs.org/dist/v22.12.0/node-v22.12.0-x64.msi"],
    ["app-release.apk", "https://github.com/me/app/releases/download/v1/app-release.apk"],
    ["passport-photo.jpg", "https://example.com/passport-photo.jpg"],
    ["7z2409-x64.exe", "https://www.7-zip.org/a/7z2409-x64.exe"],
    ["Password_Manager_Setup.exe", "https://example.com/Password_Manager_Setup.exe"],
  ]) assert.equal(r({ filename: "C:\\Users\\me\\Downloads\\" + filename, url }), null, filename);
});

test("disguised extensions -> block", () => {
  assert.equal(r({ filename: "invoice\u202Efdp.exe", url: "https://x.com/a" }), "block:hidden-extension");
  assert.equal(r({ filename: "Payment_Receipt.pdf.exe", url: "https://x.com/a" }), "block:double-extension");
  assert.equal(r({ filename: "photo.JPG.scr", url: "https://x.com/a" }), "block:double-extension");
  assert.equal(r({ filename: "bill.pdf          .exe", url: "https://x.com/a" }), "block:double-extension");
  assert.equal(r({ filename: "document_________.exe", url: "https://x.com/a" }), "block:padded-extension");
  assert.equal(r({ filename: "setup.exe", url: "https://bad.example/setup.exe", listed: true }), "block:listed-site");
});

test("script / shortcut / disk-image types -> warn", () => {
  for (const f of ["update.hta", "invoice.vbs", "fix.ps1", "run.bat", "Document.lnk", "Order.iso", "scan.js", "a.cmd", "x.wsf"]) {
    assert.equal(r({ filename: f, url: "https://x.com/" + f }), "warn:script-type", f);
  }
});

test("stealer lures: cracked software, password in the name", () => {
  assert.equal(r({ filename: "Adobe_Photoshop_2026_Crack.zip", url: "https://x.com/a" }), "warn:cracked-software");
  assert.equal(r({ filename: "KMSpico_setup.exe", url: "https://x.com/a" }), "warn:cracked-software");
  assert.equal(r({ filename: "Office-Activator.rar", url: "https://x.com/a" }), "warn:cracked-software");
  assert.equal(r({ filename: "Setup_Pass_2026.zip", url: "https://x.com/a" }), "warn:password-archive");
  assert.equal(r({ filename: "Full Version (password 1234).rar", url: "https://x.com/a" }), "warn:password-archive");
  assert.equal(r({ filename: "crack-the-code-poster.pdf", url: "https://x.com/a" }), null);   // not a program
});

test("where it came from: built in the page, bare IP, a page Hamyra already flagged", () => {
  assert.equal(r({ filename: "Invoice.zip", url: "blob:null/0b1c" }), "warn:built-in-page");          // .html attachment opened from disk
  assert.equal(r({ filename: "Invoice.exe", url: "blob:https://x.com/0b1c" }), "warn:built-in-page");  // a program built in any page
  assert.equal(r({ filename: "Invoice.msi", url: "data:application/octet-stream;base64,AA" }), "warn:built-in-page");
  // web apps build zips in the page all the time (Google Flow / Photos "download all", Canva): not flagged
  assert.equal(r({ filename: "flow-videos.zip", url: "blob:https://labs.google/0b1c", referrer: "https://labs.google/fx/tools/flow" }), null);
  assert.equal(r({ filename: "Invoice.zip", url: "blob:https://x.com/0b1c" }), null);
  assert.equal(r({ filename: "report.csv", url: "blob:https://x.com/0b1c" }), null);
  assert.equal(r({ filename: "setup.exe", url: "http://185.12.4.9/setup.exe" }), "warn:ip-address");
  for (const ip of ["127.0.0.1:8080", "192.168.0.1", "10.0.0.5", "172.20.1.1", "[::1]"]) assert.equal(r({ filename: "firmware.exe", url: `http://${ip}/firmware.exe` }), null, ip);
  assert.equal(r({ filename: "movie.zip", url: "https://cdn.x.com/movie.zip", flagged: true }), "warn:flagged-page");
  assert.equal(r({ filename: "movie.mp4", url: "https://cdn.x.com/movie.mp4", flagged: true }), null);
});

test("fake money apps (.apk named after a bank / MFS)", () => {
  assert.equal(r({ filename: "bKash_Update_2026.apk", url: "https://x.com/a" }), "warn:money-app");
  assert.equal(r({ filename: "Nagad-Bonus.apk", url: "https://x.com/a" }), "warn:money-app");
  assert.equal(r({ filename: "game.apk", url: "https://x.com/a" }), null);
});

test("name taken from the URL when the browser has none yet", () => {
  assert.equal(r({ filename: "", url: "https://x.com/files/Payment.pdf.exe?id=1" }), "block:double-extension");
  assert.equal(r({ filename: "", url: "https://x.com/" }), null);
  assert.equal(dv(null), null);
});
