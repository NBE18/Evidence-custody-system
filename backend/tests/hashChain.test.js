import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "crypto";
import {
  GENESIS_HASH,
  createEntry,
  computeEntryHash,
  verifyChain,
} from "../src/services/hashChain.js";

const KEY = "test-secret-key";

// Build a sample chain: COLLECTED -> TRANSFERRED -> ANALYZED -> EXPORTED
function buildChain() {
  const steps = [
    { action: "COLLECTED", userId: "officer-1", details: { sha256: "ab".repeat(32), place: "Douala" } },
    { action: "TRANSFERRED", userId: "officer-1", details: { to: "analyst-7" } },
    { action: "ANALYZED", userId: "analyst-7", details: { tool: "Autopsy" } },
    { action: "EXPORTED", userId: "analyst-7", details: { format: "PDF" } },
  ];
  let prev = GENESIS_HASH;
  return steps.map((s, i) => {
    const e = createEntry(
      prev,
      { evidenceId: "EV-001", timestampMs: 1765700000000 + i * 1000, ...s },
      KEY
    );
    prev = e.entryHash;
    return { id: i + 1, ...e };
  });
}

test("untouched chain is valid", () => {
  const result = verifyChain(buildChain(), KEY);
  assert.equal(result.valid, true);
  assert.equal(result.checked, 4);
});

test("first entry starts from the genesis hash", () => {
  assert.equal(buildChain()[0].prevHash, GENESIS_HASH);
});

test("editing a row's content is caught at that row", () => {
  const rows = buildChain();
  rows[1].details = JSON.stringify({ to: "someone-else" });
  const result = verifyChain(rows, KEY);
  assert.equal(result.valid, false);
  assert.equal(result.brokenAt, 2);
  assert.equal(result.reason, "ENTRY_MODIFIED");
});

test("editing a row and recomputing its hash is caught at the next row", () => {
  const rows = buildChain();
  rows[1].userId = "corrupt-admin";
  rows[1].entryHash = computeEntryHash(rows[1].prevHash, rows[1], KEY);
  const result = verifyChain(rows, KEY);
  assert.equal(result.valid, false);
  assert.equal(result.brokenAt, 3);
  assert.equal(result.reason, "LINK_BROKEN");
});

test("deleting a middle row is caught", () => {
  const rows = buildChain();
  rows.splice(1, 1);
  const result = verifyChain(rows, KEY);
  assert.equal(result.valid, false);
  assert.equal(result.brokenAt, 3);
  assert.equal(result.reason, "LINK_BROKEN");
});

test("swapping two rows is caught", () => {
  const rows = buildChain();
  [rows[1], rows[2]] = [rows[2], rows[1]];
  assert.equal(verifyChain(rows, KEY).valid, false);
});

test("changing the original file hash inside row 1 is caught", () => {
  const rows = buildChain();
  rows[0].details = JSON.stringify({ sha256: "cd".repeat(32), place: "Douala" });
  const result = verifyChain(rows, KEY);
  assert.equal(result.valid, false);
  assert.equal(result.brokenAt, 1);
});

test("changing a timestamp is caught", () => {
  const rows = buildChain();
  rows[2].timestampMs += 60000;
  assert.equal(verifyChain(rows, KEY).brokenAt, 3);
});

test("rewriting the whole chain without the secret key is caught", () => {
  // Attacker has the database but not the HMAC key, so they use their own.
  const rows = buildChain();
  rows[1].userId = "corrupt-admin";
  let prev = GENESIS_HASH;
  for (const r of rows) {
    r.prevHash = prev;
    r.entryHash = computeEntryHash(prev, r, "attacker-guess");
    prev = r.entryHash;
  }
  const result = verifyChain(rows, KEY);
  assert.equal(result.valid, false);
  assert.equal(result.brokenAt, 1);
});

test("rewriting the whole chain WITH the key is caught by the anchor", () => {
  const original = buildChain();
  const anchor = original[original.length - 1].entryHash;

  const rows = buildChain();
  rows[1].userId = "corrupt-admin";
  let prev = GENESIS_HASH;
  for (const r of rows) {
    r.prevHash = prev;
    r.entryHash = computeEntryHash(prev, r, KEY);
    prev = r.entryHash;
  }
  assert.equal(verifyChain(rows, KEY).valid, true); // chain alone looks fine
  const result = verifyChain(rows, KEY, anchor);
  assert.equal(result.valid, false);
  assert.equal(result.reason, "ANCHOR_MISMATCH");
});

test("cutting rows off the end is caught by the anchor", () => {
  const rows = buildChain();
  const anchor = rows[rows.length - 1].entryHash;
  rows.pop();
  assert.equal(verifyChain(rows, KEY, anchor).reason, "ANCHOR_MISMATCH");
});

test("same entry always gives the same hash", () => {
  const e = { evidenceId: "EV-1", userId: "u", action: "VERIFIED", details: "{}", timestampMs: 1 };
  assert.equal(computeEntryHash(GENESIS_HASH, e, KEY), computeEntryHash(GENESIS_HASH, e, KEY));
  assert.match(computeEntryHash(GENESIS_HASH, e, KEY), /^[0-9a-f]{64}$/);
});

test("hash is not plain SHA-256 (key is required)", () => {
  const e = { evidenceId: "EV-1", userId: "u", action: "VERIFIED", details: "{}", timestampMs: 1 };
  const plain = crypto.createHash("sha256").update(JSON.stringify([GENESIS_HASH, "EV-1", "u", "VERIFIED", "{}", 1])).digest("hex");
  assert.notEqual(computeEntryHash(GENESIS_HASH, e, KEY), plain);
  assert.throws(() => computeEntryHash(GENESIS_HASH, e, ""));
});
