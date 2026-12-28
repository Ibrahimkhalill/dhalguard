/* R16 wallet-drainer decoding (src/shared/detect.js walletVerdict). */
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
require("../src/shared/psl.js");
const D = require("../src/shared/detect.js");
const INTEL = require("../src/shared/intel.js");

const ATTACKER = "0x1111111111111111111111111111111111111111";
const ME = "0x2222222222222222222222222222222222222222";
const pad = (hex) => hex.replace(/^0x/, "").padStart(64, "0");
const MAX = "f".repeat(64);
const v = (o) => D.walletVerdict({ dapps: INTEL.dapps, host: "claim-airdrop.xyz", ...o });

test("eth_sign (blind hash) -> block everywhere, even on a known dApp or a trusted site", () => {
  assert.equal(v({ method: "eth_sign", params: [ME, "0x" + "ab".repeat(32)] }).level, "block");
  assert.equal(v({ method: "eth_sign", params: [], host: "app.uniswap.org", trusted: true }).reason, "blind");
});

test("unlimited approve() on an unknown site -> warn with spender", () => {
  const data = "0x095ea7b3" + pad(ATTACKER) + MAX;
  const r = v({ method: "eth_sendTransaction", params: [{ from: ME, to: "0xToken", data }] });
  assert.equal(r.level, "warn"); assert.equal(r.reason, "approveMax"); assert.equal(r.spender, ATTACKER);
});

test("limited approve() and plain transfers pass", () => {
  assert.equal(v({ method: "eth_sendTransaction", params: [{ data: "0x095ea7b3" + pad(ATTACKER) + pad("0x3e8") }] }), null);
  assert.equal(v({ method: "eth_sendTransaction", params: [{ data: "0xa9059cbb" + pad(ATTACKER) + pad("0x3e8") }] }), null);
  assert.equal(v({ method: "eth_sendTransaction", params: [{ to: ATTACKER, value: "0x1" }] }), null);
});

test("setApprovalForAll(true) -> warn; false (revoke) passes", () => {
  assert.equal(v({ method: "eth_sendTransaction", params: [{ data: "0xa22cb465" + pad(ATTACKER) + pad("0x1") }] }).reason, "approveAll");
  assert.equal(v({ method: "eth_sendTransaction", params: [{ data: "0xa22cb465" + pad(ATTACKER) + pad("0x0") }] }), null);
});

test("EIP-2612 Permit and Permit2 typed data -> warn (string or object param, any order)", () => {
  const permit = { primaryType: "Permit", domain: { verifyingContract: "0xUSDC" }, message: { owner: ME, spender: ATTACKER, value: "115792089237316195423570985008687907853269984665640564039457584007913129639935", deadline: "9999999999" } };
  const r = v({ method: "eth_signTypedData_v4", params: [ME, JSON.stringify(permit)] });
  assert.equal(r.reason, "permit"); assert.equal(r.amount, "unlimited"); assert.equal(r.spender, ATTACKER);
  const p2 = { primaryType: "PermitSingle", message: { details: { token: "0xT", amount: "1000" }, spender: ATTACKER } };
  assert.equal(v({ method: "eth_signTypedData_v4", params: [p2, ME] }).amount, "limited");
});

test("approvals and permits on a well-known dApp or a trusted site pass", () => {
  const data = "0x095ea7b3" + pad(ATTACKER) + MAX;
  assert.equal(v({ method: "eth_sendTransaction", params: [{ data }], host: "app.uniswap.org" }), null);
  assert.equal(v({ method: "eth_sendTransaction", params: [{ data }], trusted: true }), null);
  // a look-alike of a dApp is not the dApp
  assert.equal(v({ method: "eth_sendTransaction", params: [{ data }], host: "app-uniswap.org" }).level, "warn");
});

test("Seaport give-away listing -> block even on opensea.io; a real listing passes", () => {
  const order = (amount) => ({ primaryType: "OrderComponents", message: { offerer: ME,
    offer: [{ itemType: 2, token: "0xNFT", identifierOrCriteria: "1", startAmount: "1", endAmount: "1" }],
    consideration: [{ itemType: 0, startAmount: amount, recipient: ME }, { itemType: 0, startAmount: "25000000000000000", recipient: "0xFee" }] } });
  assert.equal(v({ method: "eth_signTypedData_v4", params: [ME, order("0")], host: "opensea.io" }).reason, "listing");
  assert.equal(v({ method: "eth_signTypedData_v4", params: [ME, order("975000000000000000")], host: "opensea.io" }), null);
});

test("ordinary requests and junk input pass", () => {
  for (const m of ["eth_accounts", "eth_requestAccounts", "personal_sign", "eth_chainId", "wallet_switchEthereumChain"]) assert.equal(v({ method: m, params: [] }), null);
  assert.equal(v({ method: "eth_signTypedData_v4", params: [ME, "{not json"] }), null);
  assert.equal(v({ method: "eth_sendTransaction", params: [null] }), null);
  assert.equal(D.walletVerdict(null), null);
  // a sign-in message (SIWE-like typed data) is not a permit
  assert.equal(v({ method: "eth_signTypedData_v4", params: [ME, { primaryType: "Login", message: { nonce: "1" } }] }), null);
});
