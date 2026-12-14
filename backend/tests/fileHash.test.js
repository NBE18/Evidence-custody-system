import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "fs";
import os from "os";
import path from "path";
import { hashFile, hashFileBoth, verifyFile } from "../src/services/fileHash.js";

function tempFile(content) {
  const p = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "ev-")), "evidence.bin");
  fs.writeFileSync(p, content);
  return p;
}

test("known SHA-256 value", async () => {
  const p = tempFile("abc");
  assert.equal(
    await hashFile(p),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  );
});

test("SHA-256 and MD5 in one pass", async () => {
  const p = tempFile("abc");
  const r = await hashFileBoth(p);
  assert.equal(r.md5, "900150983cd24fb0d6963f7d28e17f72");
  assert.equal(r.size, 3);
});

test("untouched file is INTACT", async () => {
  const p = tempFile("disk image contents");
  const original = await hashFile(p);
  assert.equal((await verifyFile(p, original)).status, "INTACT");
});

test("changing one byte makes the file TAMPERED", async () => {
  const p = tempFile("disk image contents");
  const original = await hashFile(p);
  const buf = fs.readFileSync(p);
  buf[0] ^= 0x01; // flip a single bit
  fs.writeFileSync(p, buf);
  const result = await verifyFile(p, original);
  assert.equal(result.status, "TAMPERED");
  assert.notEqual(result.actual, original);
});

test("large file is hashed in chunks", async () => {
  const p = tempFile(Buffer.alloc(5 * 1024 * 1024, 7)); // 5 MB
  assert.match(await hashFile(p), /^[0-9a-f]{64}$/);
});
