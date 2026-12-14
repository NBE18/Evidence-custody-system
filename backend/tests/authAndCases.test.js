import { test, before, beforeEach } from "node:test";
import assert from "node:assert/strict";
import request from "supertest";
import jwt from "jsonwebtoken";
import { createApp } from "../src/app.js";
import { hashPassword } from "../src/services/passwords.js";
import { memoryUserRepo, memoryCaseRepo } from "./helpers/memoryRepos.js";

const JWT_SECRET = "test-jwt-secret";
const PASSWORD = "CorrectHorse99";

let app, userRepo, tokens, users, precomputedHash;

before(async () => {
  precomputedHash = await hashPassword(PASSWORD);
});

async function login(email, password = PASSWORD) {
  return request(app).post("/api/auth/login").send({ email, password });
}

beforeEach(async () => {
  userRepo = memoryUserRepo();
  const caseRepo = memoryCaseRepo(userRepo);
  app = createApp({ userRepo, caseRepo, jwtSecret: JWT_SECRET });

  users = {};
  tokens = {};
  for (const role of ["ADMIN", "INVESTIGATOR", "ANALYST", "AUDITOR"]) {
    const email = `${role.toLowerCase()}@police.cm`;
    users[role] = await userRepo.create({ fullName: `Test ${role}`, email, passwordHash: precomputedHash, role });
    tokens[role] = jwt.sign({ sub: users[role].id, role }, JWT_SECRET, { algorithm: "HS256", expiresIn: "1h" });
  }
});

const as = (role) => ({ Authorization: `Bearer ${tokens[role]}` });

// ---------------- Login ----------------

test("login with correct password returns a token and no password hash", async () => {
  const res = await login("admin@police.cm");
  assert.equal(res.status, 200);
  assert.ok(res.body.token);
  assert.equal(res.body.user.role, "ADMIN");
  assert.equal(res.body.user.passwordHash, undefined);
});

test("wrong password and unknown email give the same error", async () => {
  const wrongPass = await login("admin@police.cm", "WrongPassword1");
  const noUser = await login("nobody@police.cm");
  assert.equal(wrongPass.status, 401);
  assert.equal(noUser.status, 401);
  assert.equal(wrongPass.body.error, noUser.body.error);
});

test("email is case-insensitive", async () => {
  assert.equal((await login("ADMIN@Police.cm")).status, 200);
});

test("requests without a token are rejected", async () => {
  assert.equal((await request(app).get("/api/cases")).status, 401);
});

test("forged token (wrong secret) is rejected", async () => {
  const fake = jwt.sign({ sub: users.ADMIN.id, role: "ADMIN" }, "attacker-secret");
  const res = await request(app).get("/api/users").set("Authorization", `Bearer ${fake}`);
  assert.equal(res.status, 401);
});

test("'none' algorithm token is rejected", async () => {
  const header = Buffer.from('{"alg":"none","typ":"JWT"}').toString("base64url");
  const body = Buffer.from(JSON.stringify({ sub: users.ADMIN.id })).toString("base64url");
  const res = await request(app).get("/api/users").set("Authorization", `Bearer ${header}.${body}.`);
  assert.equal(res.status, 401);
});

test("expired token is rejected", async () => {
  const old = jwt.sign({ sub: users.ADMIN.id }, JWT_SECRET, { expiresIn: -10 });
  const res = await request(app).get("/api/auth/me").set("Authorization", `Bearer ${old}`);
  assert.equal(res.status, 401);
});

test("/me returns the logged-in user", async () => {
  const res = await request(app).get("/api/auth/me").set(as("ANALYST"));
  assert.equal(res.status, 200);
  assert.equal(res.body.user.role, "ANALYST");
});

test("disabled account is locked out immediately, even with a valid token", async () => {
  await request(app).patch(`/api/users/${users.ANALYST.id}`).set(as("ADMIN")).send({ isActive: false });
  assert.equal((await request(app).get("/api/auth/me").set(as("ANALYST"))).status, 401);
  assert.equal((await login("analyst@police.cm")).status, 401);
});

test("role in the token cannot be used to escalate (role is read from the database)", async () => {
  const sneaky = jwt.sign({ sub: users.ANALYST.id, role: "ADMIN" }, JWT_SECRET);
  const res = await request(app).get("/api/users").set("Authorization", `Bearer ${sneaky}`);
  assert.equal(res.status, 403);
});

// ---------------- User management (Admin only) ----------------

test("admin can create a user", async () => {
  const res = await request(app).post("/api/users").set(as("ADMIN")).send({
    fullName: "New Analyst", email: "new@police.cm", password: "AnotherPass12", role: "ANALYST",
  });
  assert.equal(res.status, 201);
  assert.equal(res.body.user.role, "ANALYST");
  assert.equal((await login("new@police.cm", "AnotherPass12")).status, 200);
});

for (const role of ["INVESTIGATOR", "ANALYST", "AUDITOR"]) {
  test(`${role} cannot create or list users`, async () => {
    const create = await request(app).post("/api/users").set(as(role)).send({
      fullName: "X", email: "x@police.cm", password: "AnotherPass12", role: "ADMIN",
    });
    assert.equal(create.status, 403);
    assert.equal((await request(app).get("/api/users").set(as(role))).status, 403);
  });
}

test("duplicate email is refused", async () => {
  const res = await request(app).post("/api/users").set(as("ADMIN")).send({
    fullName: "Dup", email: "analyst@police.cm", password: "AnotherPass12", role: "ANALYST",
  });
  assert.equal(res.status, 409);
});

test("short password and invalid role are refused", async () => {
  const short = await request(app).post("/api/users").set(as("ADMIN")).send({
    fullName: "A", email: "a@police.cm", password: "short", role: "ANALYST",
  });
  const badRole = await request(app).post("/api/users").set(as("ADMIN")).send({
    fullName: "A", email: "a@police.cm", password: "AnotherPass12", role: "SUPERUSER",
  });
  assert.equal(short.status, 400);
  assert.equal(badRole.status, 400);
});

test("admin cannot disable or demote their own account", async () => {
  const off = await request(app).patch(`/api/users/${users.ADMIN.id}`).set(as("ADMIN")).send({ isActive: false });
  const demote = await request(app).patch(`/api/users/${users.ADMIN.id}`).set(as("ADMIN")).send({ role: "ANALYST" });
  assert.equal(off.status, 400);
  assert.equal(demote.status, 400);
});

test("admin can change another user's role", async () => {
  const res = await request(app).patch(`/api/users/${users.ANALYST.id}`).set(as("ADMIN")).send({ role: "AUDITOR" });
  assert.equal(res.status, 200);
  assert.equal(res.body.user.role, "AUDITOR");
});

// ---------------- Cases ----------------

test("investigator can create a case with an auto case number", async () => {
  const res = await request(app).post("/api/cases").set(as("INVESTIGATOR")).send({
    title: "Phone fraud - Douala", description: "Mobile money scam",
  });
  assert.equal(res.status, 201);
  assert.match(res.body.case.caseNumber, /^CASE-\d{4}-0001$/);
  assert.equal(res.body.case.status, "OPEN");
  assert.equal(res.body.case.createdBy, users.INVESTIGATOR.id);
});

for (const role of ["ANALYST", "AUDITOR"]) {
  test(`${role} cannot create a case`, async () => {
    const res = await request(app).post("/api/cases").set(as(role)).send({ title: "Not allowed" });
    assert.equal(res.status, 403);
  });
}

test("every role can view cases", async () => {
  await request(app).post("/api/cases").set(as("INVESTIGATOR")).send({ title: "Case one" });
  for (const role of ["ADMIN", "INVESTIGATOR", "ANALYST", "AUDITOR"]) {
    const res = await request(app).get("/api/cases").set(as(role));
    assert.equal(res.status, 200);
    assert.equal(res.body.cases.length, 1);
  }
});

test("case title is required", async () => {
  const res = await request(app).post("/api/cases").set(as("INVESTIGATOR")).send({ description: "no title" });
  assert.equal(res.status, 400);
});

test("view one case, close it, and filter by status", async () => {
  const created = (await request(app).post("/api/cases").set(as("INVESTIGATOR")).send({ title: "Case A" })).body.case;
  await request(app).post("/api/cases").set(as("INVESTIGATOR")).send({ title: "Case B" });

  const one = await request(app).get(`/api/cases/${created.id}`).set(as("AUDITOR"));
  assert.equal(one.body.case.title, "Case A");

  const closed = await request(app).patch(`/api/cases/${created.id}/status`).set(as("INVESTIGATOR")).send({ status: "CLOSED" });
  assert.equal(closed.body.case.status, "CLOSED");

  const open = await request(app).get("/api/cases?status=OPEN").set(as("ADMIN"));
  assert.equal(open.body.cases.length, 1);
});

test("analyst cannot change case status", async () => {
  const created = (await request(app).post("/api/cases").set(as("INVESTIGATOR")).send({ title: "Case A" })).body.case;
  const res = await request(app).patch(`/api/cases/${created.id}/status`).set(as("ANALYST")).send({ status: "CLOSED" });
  assert.equal(res.status, 403);
});

test("unknown or malformed case id returns 404", async () => {
  assert.equal((await request(app).get("/api/cases/not-a-uuid").set(as("ADMIN"))).status, 404);
  assert.equal((await request(app).get(`/api/cases/${crypto.randomUUID()}`).set(as("ADMIN"))).status, 404);
});

test("broken JSON body returns 400, not a crash", async () => {
  const res = await request(app).post("/api/cases").set(as("INVESTIGATOR"))
    .set("Content-Type", "application/json").send("{bad json");
  assert.equal(res.status, 400);
});


test("security headers are present and X-Powered-By is hidden", async () => {
  const res = await request(app).get("/api/health");
  assert.equal(res.status, 200);
  assert.equal(res.headers["x-powered-by"], undefined);
  assert.equal(res.headers["x-content-type-options"], "nosniff");
  assert.equal(res.headers["x-frame-options"], "DENY");
});

test("brute-force login attempts are rate-limited with HTTP 429", async () => {
  const strictApp = createApp({
    userRepo,
    caseRepo: memoryCaseRepo(userRepo),
    jwtSecret: JWT_SECRET,
    loginRateLimit: { windowMs: 60_000, maxAttempts: 3 },
  });

  for (let i = 0; i < 3; i++) {
    const attempt = await request(strictApp)
      .post("/api/auth/login")
      .send({ email: "admin@police.cm", password: "WrongPassword!" });
    assert.equal(attempt.status, 401);
  }
  const blocked = await request(strictApp)
    .post("/api/auth/login")
    .send({ email: "admin@police.cm", password: "WrongPassword!" });
  assert.equal(blocked.status, 429);
});


test("self-registration creates a non-admin officer account and blocks self-assigning ADMIN", async () => {
  const ok = await request(app).post("/api/auth/register").send({
    fullName: "Inspector Fon",
    email: "fon@cyber.cm",
    password: "StrongPassword2026!",
    role: "INVESTIGATOR",
  });
  assert.equal(ok.status, 201);
  assert.ok(ok.body.token);
  assert.equal(ok.body.user.role, "INVESTIGATOR");

  const escalation = await request(app).post("/api/auth/register").send({
    fullName: "Rogue Admin",
    email: "rogue@cyber.cm",
    password: "StrongPassword2026!",
    role: "ADMIN",
  });
  assert.equal(escalation.status, 400);
});

test("Google Sign-In verifies ID token, provisions first-time user, and blocks disabled account", async () => {
  const googleApp = createApp({
    userRepo,
    caseRepo: memoryCaseRepo(userRepo),
    jwtSecret: JWT_SECRET,
    googleClientId: "test-google-client-id.apps.googleusercontent.com",
    verifyGoogleToken: async (credential) => {
      if (credential === "valid-google-jwt-token-1234567890") {
        return { email: "briannjume94@gmail.com", fullName: "Njume Brian Epie" };
      }
      return null;
    },
  });

  const cfg = await request(googleApp).get("/api/auth/config");
  assert.equal(cfg.body.googleClientId, "test-google-client-id.apps.googleusercontent.com");

  const first = await request(googleApp)
    .post("/api/auth/google")
    .send({ credential: "valid-google-jwt-token-1234567890" });
  assert.equal(first.status, 200);
  assert.ok(first.body.token);
  assert.equal(first.body.user.email, "briannjume94@gmail.com");
  assert.equal(first.body.user.role, "INVESTIGATOR");

  const bad = await request(googleApp)
    .post("/api/auth/google")
    .send({ credential: "forged-google-token-0000000000" });
  assert.equal(bad.status, 401);

  // Disable user -> subsequent Google Sign-In must fail with 401
  await userRepo.update(first.body.user.id, { isActive: false });
  const disabled = await request(googleApp)
    .post("/api/auth/google")
    .send({ credential: "valid-google-jwt-token-1234567890" });
  assert.equal(disabled.status, 401);
});
