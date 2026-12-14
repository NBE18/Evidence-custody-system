import { test, before, beforeEach } from "node:test";
import assert from "node:assert/strict";
import request from "supertest";
import jwt from "jsonwebtoken";
import { createApp } from "../src/app.js";
import { hashPassword } from "../src/services/passwords.js";
import { memoryUserRepo, memoryCaseRepo } from "./helpers/memoryRepos.js";

const JWT_SECRET = "legal-agent-test-jwt";
let app, userRepo, caseRepo, invToken, auditorToken, preHash;

before(async () => {
  preHash = await hashPassword("ForensicPass99!");
});

beforeEach(async () => {
  userRepo = memoryUserRepo();
  caseRepo = memoryCaseRepo(userRepo);
  app = createApp({ userRepo, caseRepo, jwtSecret: JWT_SECRET });

  const inv = await userRepo.create({
    fullName: "Inspector Njume Brian",
    email: "inv@cyber.cm",
    passwordHash: preHash,
    role: "INVESTIGATOR",
  });
  const aud = await userRepo.create({
    fullName: "Auditor Mbah",
    email: "aud@cyber.cm",
    passwordHash: preHash,
    role: "AUDITOR",
  });

  invToken = jwt.sign({ sub: inv.id, role: "INVESTIGATOR" }, JWT_SECRET, {
    algorithm: "HS256",
    expiresIn: "1h",
  });
  auditorToken = jwt.sign({ sub: aud.id, role: "AUDITOR" }, JWT_SECRET, {
    algorithm: "HS256",
    expiresIn: "1h",
  });
});

test("recognizes Mobile Money Phishing Ring under Law 2010/012 Section 73 and Penal Code Section 318", async () => {
  const res = await request(app)
    .post("/api/cases/suggest-legal-description")
    .set("Authorization", `Bearer ${invToken}`)
    .send({ caseTitle: "Mobile Money Phishing Ring", language: "en" });

  assert.equal(res.status, 200);
  assert.ok(res.body.confidence_score >= 0.7);
  assert.ok(res.body.suggested_description.length > 100);
  const ids = res.body.matched_laws.map((l) => l.id);
  assert.ok(ids.includes("L2010_012_S73"));
  assert.match(res.body.matched_laws[0].statutory_penalties.fine_fcfa, /FCFA/);
});

test("recognizes Unauthorized Bank Server Access under Law 2010/012 Section 65", async () => {
  const res = await request(app)
    .post("/api/cases/suggest-legal-description")
    .set("Authorization", `Bearer ${invToken}`)
    .send({ caseTitle: "Unauthorized Bank Server Access", language: "en" });

  assert.equal(res.status, 200);
  assert.equal(res.body.matched_laws[0].id, "L2010_012_S65");
  assert.match(res.body.suggested_description, /Section 65/i);
});

test("recognizes WhatsApp Blackmail & Sextortion in French under Law 2010/012 Section 75 & Penal Code 301", async () => {
  const res = await request(app)
    .post("/api/cases/suggest-legal-description")
    .set("Authorization", `Bearer ${invToken}`)
    .send({ caseTitle: "WhatsApp Blackmail & Sextortion", language: "fr" });

  assert.equal(res.status, 200);
  assert.equal(res.body.language, "fr");
  const ids = res.body.matched_laws.map((l) => l.id);
  assert.ok(ids.includes("L2010_012_S75"));
  assert.match(res.body.suggested_description, /Enquête|Procédure|Dossier/i);
});

test("persists citedArticles on created case and enforces RBAC on suggestion endpoint", async () => {
  const forbidden = await request(app)
    .post("/api/cases/suggest-legal-description")
    .set("Authorization", `Bearer ${auditorToken}`)
    .send({ caseTitle: "Mobile Money Phishing Ring" });
  assert.equal(forbidden.status, 403);

  const sug = await request(app)
    .post("/api/cases/suggest-legal-description")
    .set("Authorization", `Bearer ${invToken}`)
    .send({ caseTitle: "Mobile Money Phishing Ring", language: "en" });

  const created = await request(app)
    .post("/api/cases")
    .set("Authorization", `Bearer ${invToken}`)
    .send({
      title: "Mobile Money Phishing Ring — Douala",
      description: sug.body.suggested_description,
      citedArticles: sug.body.matched_laws,
    });

  assert.equal(created.status, 201);
  assert.ok(created.body.case.citedArticles.length >= 1);
  assert.equal(created.body.case.citedArticles[0].short_citation, "Law 2010/012 §73");
});
